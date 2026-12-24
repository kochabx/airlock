package runner

import (
	"bufio"
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/tools/cache"
	"k8s.io/utils/ptr"
)

type podLogStream struct {
	podName   string
	cancel    context.CancelFunc
	ring      *StderrRing
	connected atomic.Bool
}

func (k *k8sDriver) startPodInformer() {
	if k.clientset == nil || k.informerStarted.Swap(true) {
		return
	}
	factory := informers.NewSharedInformerFactoryWithOptions(
		k.clientset,
		5*time.Minute,
		informers.WithNamespace(k.namespace),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.LabelSelector = k8sManagedSelector
		}),
	)
	podInformer := factory.Core().V1().Pods()
	k.podLister = podInformer.Lister()

	onPodEvent := func(obj any) {
		pod, ok := obj.(*corev1.Pod)
		if !ok {
			if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				pod, _ = tombstone.Obj.(*corev1.Pod)
			}
		}
		if pod == nil {
			return
		}
		if up := pod.Labels[k8sUpstreamLabel]; up != "" {
			k.syncPodLogTailer(up)
		}
	}
	_, _ = podInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    onPodEvent,
		UpdateFunc: func(_, newObj any) { onPodEvent(newObj) },
		DeleteFunc: onPodEvent,
	})

	factory.Start(k.bgCtx.Done())
	k.bgWG.Go(func() {
		if cache.WaitForCacheSync(k.bgCtx.Done(), podInformer.Informer().HasSynced) {
			k.podSynced.Store(true)
		}
		<-k.bgCtx.Done()
		factory.Shutdown()
	})
}

func (k *k8sDriver) listManagedPods(ctx context.Context) ([]*corev1.Pod, error) {
	if k.podSynced.Load() && k.podLister != nil {
		return k.podLister.Pods(k.namespace).List(labels.Everything())
	}
	list, err := k.clientset.CoreV1().Pods(k.namespace).List(ctx, metav1.ListOptions{
		LabelSelector: k8sManagedSelector,
	})
	if err != nil {
		return nil, err
	}
	out := make([]*corev1.Pod, len(list.Items))
	for i := range list.Items {
		out[i] = &list.Items[i]
	}
	return out, nil
}

func (k *k8sDriver) Status(ctx context.Context) map[string]controlplane.UpstreamRuntimeState {
	out := map[string]controlplane.UpstreamRuntimeState{}
	pods, err := k.listManagedPods(ctx)
	if err != nil {
		return out
	}
	selected := make(map[string]*corev1.Pod)
	for _, pod := range pods {
		up := pod.Labels[k8sUpstreamLabel]
		if up == "" {
			continue
		}
		if prev, ok := selected[up]; ok {
			if pod.CreationTimestamp.Before(&prev.CreationTimestamp) ||
				(pod.CreationTimestamp.Equal(&prev.CreationTimestamp) && pod.Name <= prev.Name) {
				continue
			}
		}
		selected[up] = pod
		out[up] = podRuntimeState(pod)
	}
	return out
}

func podRuntimeState(pod *corev1.Pod) controlplane.UpstreamRuntimeState {
	st := controlplane.UpstreamRuntimeState{Phase: "starting"}
	if len(pod.Status.ContainerStatuses) > 0 {
		cs := pod.Status.ContainerStatuses[0]
		st.ConsecutiveFailures = int(cs.RestartCount)
		if cs.LastTerminationState.Terminated != nil {
			code := int(cs.LastTerminationState.Terminated.ExitCode)
			st.LastExitCode = &code
		}
		switch {
		case cs.Ready:
			st.Phase = "ready"
			st.PullProgress = 100
		case cs.State.Waiting != nil:
			reason := cs.State.Waiting.Reason
			st.LastError = cs.State.Waiting.Message
			if st.LastError == "" {
				st.LastError = reason
			}
			if strings.Contains(reason, "ImagePull") || reason == "Pulling" {
				st.Phase = "pulling"
			} else if reason == "CrashLoopBackOff" {
				st.Phase = "backoff"
				if cs.LastTerminationState.Terminated != nil && cs.LastTerminationState.Terminated.Message != "" {
					st.LastError = cs.LastTerminationState.Terminated.Message
				}
			}
		case cs.State.Terminated != nil:
			code := int(cs.State.Terminated.ExitCode)
			st.LastExitCode = &code
			st.Phase = "backoff"
			st.LastError = cs.State.Terminated.Message
			if st.LastError == "" && cs.State.Terminated.Reason != "" {
				st.LastError = fmt.Sprintf("%s (exit code %d)", cs.State.Terminated.Reason, code)
			}
		}
	}
	if st.Phase == "starting" {
		for _, ics := range pod.Status.InitContainerStatuses {
			if ics.Ready {
				continue
			}
			if ics.State.Waiting != nil {
				reason := ics.State.Waiting.Reason
				msg := ics.State.Waiting.Message
				if msg == "" {
					msg = reason
				}
				if strings.Contains(reason, "ImagePull") || reason == "Pulling" {
					st.Phase = "pulling"
					st.LastError = msg
				} else if reason == "CrashLoopBackOff" {
					st.Phase = "backoff"
					st.LastError = msg
				}
			} else if ics.State.Terminated != nil && ics.State.Terminated.ExitCode != 0 {
				code := int(ics.State.Terminated.ExitCode)
				st.LastExitCode = &code
				st.Phase = "backoff"
				st.LastError = ics.State.Terminated.Message
				if st.LastError == "" {
					st.LastError = fmt.Sprintf("init container %s exited with code %d", ics.Name, code)
				}
			}
		}
	}
	return st
}

func (k *k8sDriver) newestPodForUpstream(ctx context.Context, upstream string) (*corev1.Pod, error) {
	if k.podSynced.Load() && k.podLister != nil {
		sel := labels.SelectorFromSet(labels.Set{k8sUpstreamLabel: upstream})
		pods, err := k.podLister.Pods(k.namespace).List(sel)
		if err != nil {
			return nil, err
		}
		return pickNewestPod(pods), nil
	}
	sel := fmt.Sprintf("%s=%s,%s", k8sUpstreamLabel, upstream, k8sManagedSelector)
	list, err := k.clientset.CoreV1().Pods(k.namespace).List(ctx, metav1.ListOptions{LabelSelector: sel})
	if err != nil {
		return nil, err
	}
	pods := make([]*corev1.Pod, len(list.Items))
	for i := range list.Items {
		pods[i] = &list.Items[i]
	}
	return pickNewestPod(pods), nil
}

func pickNewestPod(pods []*corev1.Pod) *corev1.Pod {
	var newest *corev1.Pod
	for _, pod := range pods {
		if newest == nil || pod.CreationTimestamp.After(newest.CreationTimestamp.Time) ||
			(pod.CreationTimestamp.Equal(&newest.CreationTimestamp) && pod.Name > newest.Name) {
			newest = pod
		}
	}
	return newest
}

func (k *k8sDriver) syncPodLogTailer(upstream string) {
	if k.podLister == nil || k.bgCtx == nil {
		return
	}
	pods, err := k.podLister.Pods(k.namespace).List(labels.SelectorFromSet(labels.Set{k8sUpstreamLabel: upstream}))
	if err != nil {
		return
	}
	newest := pickNewestPod(pods)
	if newest == nil {
		k.mu.Lock()
		if s, ok := k.logStreams[upstream]; ok {
			if s.cancel != nil {
				s.cancel()
			}
			delete(k.logStreams, upstream)
		}
		k.mu.Unlock()
		return
	}
	if newest.Status.Phase != corev1.PodRunning &&
		newest.Status.Phase != corev1.PodSucceeded &&
		newest.Status.Phase != corev1.PodFailed &&
		len(newest.Status.ContainerStatuses) == 0 {
		return
	}

	k.mu.Lock()
	if k.closed {
		k.mu.Unlock()
		return
	}
	if k.logStreams == nil {
		k.logStreams = make(map[string]*podLogStream)
	}
	if existing, ok := k.logStreams[upstream]; ok {
		if existing.podName == newest.Name {
			k.mu.Unlock()
			return
		}
		if existing.cancel != nil {
			existing.cancel()
		}
	}

	tailCtx, cancel := context.WithCancel(k.bgCtx)
	stream := &podLogStream{
		podName: newest.Name,
		cancel:  cancel,
		ring:    NewStderrRing(),
	}
	k.logStreams[upstream] = stream
	k.bgWG.Go(func() {
		k.runPodLogTailer(tailCtx, newest.Name, stream)
	})
	k.mu.Unlock()
}

func (k *k8sDriver) runPodLogTailer(ctx context.Context, podName string, s *podLogStream) {
	backoff := time.Second
	var lastSeen time.Time
	for ctx.Err() == nil {
		opts := &corev1.PodLogOptions{
			Container:  "mcp",
			Follow:     true,
			Timestamps: true,
		}
		if lastSeen.IsZero() {
			opts.TailLines = ptr.To[int64](100)
		} else {
			opts.SinceTime = &metav1.Time{Time: lastSeen.Add(time.Nanosecond)}
		}
		rc, err := k.clientset.CoreV1().Pods(k.namespace).GetLogs(podName, opts).Stream(ctx)
		if err == nil {
			s.connected.Store(true)
			scanner := bufio.NewScanner(rc)
			scanner.Buffer(make([]byte, 0, 4096), 64*1024)
			for scanner.Scan() {
				stamp, message, ok := strings.Cut(scanner.Text(), " ")
				if !ok {
					continue
				}
				at, parseErr := time.Parse(time.RFC3339Nano, stamp)
				if parseErr != nil || at.UnixNano() <= 0 {
					continue
				}
				if !lastSeen.IsZero() && !at.After(lastSeen) {
					continue
				}
				lastSeen = at
				s.ring.Push(at, message)
			}
			if scanner.Err() == nil {
				backoff = time.Second
			}
			_ = rc.Close()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			backoff = min(backoff*2, 15*time.Second)
		}
	}
}

func (k *k8sDriver) Logs(ctx context.Context, name string, sinceSeq uint64) (controlplane.RunnerLogs, error) {
	if !validWorkloadName.MatchString(name) {
		return controlplane.RunnerLogs{}, controlplane.ErrUpstreamNotFound
	}

	k.mu.RLock()
	stream := k.logStreams[name]
	k.mu.RUnlock()
	if stream != nil && stream.connected.Load() {
		return stream.ring.Snapshot(sinceSeq), nil
	}

	newest, err := k.newestPodForUpstream(ctx, name)
	if err != nil {
		return controlplane.RunnerLogs{}, fmt.Errorf("list pods for %q: %w", name, err)
	}
	if newest == nil {
		return controlplane.RunnerLogs{}, nil
	}
	raw, err := k.clientset.CoreV1().Pods(k.namespace).GetLogs(newest.Name, &corev1.PodLogOptions{
		Container:  "mcp",
		TailLines:  ptr.To[int64](100),
		Timestamps: true,
	}).DoRaw(ctx)
	if err != nil {
		return controlplane.RunnerLogs{}, fmt.Errorf("read pod logs %q: %w", newest.Name, err)
	}
	return parseK8sPodLogs(raw, sinceSeq), nil
}

func parseK8sPodLogs(raw []byte, sinceSeq uint64) controlplane.RunnerLogs {
	var out controlplane.RunnerLogs
	var seq uint64
	for line := range strings.SplitSeq(strings.TrimRight(string(raw), "\n"), "\n") {
		stamp, message, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil || at.UnixNano() <= 0 {
			continue
		}
		seq++
		if seq > sinceSeq {
			out.Lines = append(out.Lines, controlplane.RunnerLogLine{Seq: seq, Time: at, Line: message})
		}
	}
	return out
}
