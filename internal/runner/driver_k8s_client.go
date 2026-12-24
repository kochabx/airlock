package runner

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"k8s.io/client-go/util/retry"
)

func (k *k8sDriver) loadPullSecretAuths(ctx context.Context) dockerAuthConfig {
	if len(k.imagePullSecrets) == 0 {
		return dockerAuthConfig{}
	}
	merged := dockerAuthConfig{Auths: make(map[string]dockerAuthEntry)}
	for _, name := range k.imagePullSecrets {
		if ctx.Err() != nil {
			break
		}
		secret, err := k.clientset.CoreV1().Secrets(k.namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil || secret.Type != corev1.SecretTypeDockerConfigJson {
			continue
		}
		raw := secret.Data[corev1.DockerConfigJsonKey]
		if len(raw) == 0 {
			continue
		}
		parsed := parseDockerConfigJSON(raw)
		maps.Copy(merged.Auths, parsed.Auths)
	}
	return merged
}

func (k *k8sDriver) ensureLeader(ctx context.Context) (bool, error) {
	k.leaderOnce.Do(func() {
		lock := &resourcelock.LeaseLock{
			LeaseMeta: metav1.ObjectMeta{
				Name:      k.leaseName,
				Namespace: k.namespace,
			},
			Client: k.clientset.CoordinationV1(),
			LockConfig: resourcelock.ResourceLockConfig{
				Identity: k.holderID,
			},
		}
		var observeOnce sync.Once
		markObserved := func() {
			observeOnce.Do(func() {
				close(k.leaderObserved)
			})
		}
		le, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
			Lock:            lock,
			ReleaseOnCancel: true,
			LeaseDuration:   30 * time.Second,
			RenewDeadline:   20 * time.Second,
			RetryPeriod:     5 * time.Second,
			Callbacks: leaderelection.LeaderCallbacks{
				OnStartedLeading: func(context.Context) {
					k.isLeader.Store(true)
					markObserved()
				},
				OnStoppedLeading: func() {
					k.isLeader.Store(false)
					markObserved()
				},
				OnNewLeader: func(identity string) {
					if identity != k.holderID {
						k.isLeader.Store(false)
					}
					markObserved()
				},
			},
		})
		if err != nil {
			markObserved()
			return
		}
		k.bgWG.Go(func() {
			le.Run(k.bgCtx)
		})
	})

	select {
	case <-k.leaderObserved:
		return k.isLeader.Load(), nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

var errBridgeTokenMissing = errors.New("bridge token secret not found")

func (k *k8sDriver) lookupBridgeToken(ctx context.Context, name string) (string, error) {
	k.mu.RLock()
	tok := k.bridgeToks[name]
	k.mu.RUnlock()
	if tok != "" {
		return tok, nil
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	s, err := k.clientset.CoreV1().Secrets(k.namespace).Get(ctx, "airlock-mcp-"+name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return "", errBridgeTokenMissing
	}
	if err != nil {
		return "", fmt.Errorf("read bridge token secret: %w", err)
	}
	raw := s.Data[k8sBridgeTokenKey]
	if len(raw) == 0 {
		return "", errors.New("invalid bridge token secret")
	}
	tok = string(raw)
	k.mu.Lock()
	k.bridgeToks[name] = tok
	k.mu.Unlock()
	return tok, nil
}

func (k *k8sDriver) getOrCreateBridgeToken(ctx context.Context, name string) (string, error) {
	tok, err := k.lookupBridgeToken(ctx, name)
	if errors.Is(err, errBridgeTokenMissing) {
		return randomHex(24), nil
	}
	return tok, err
}

func upsertResource[T metav1.Object](
	ctx context.Context,
	name string,
	desired T,
	get func(context.Context, string, metav1.GetOptions) (T, error),
	create func(context.Context, T, metav1.CreateOptions) (T, error),
	update func(context.Context, T, metav1.UpdateOptions) (T, error),
	prepareUpdate func(existing, desired T),
) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		existing, err := get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			_, err = create(ctx, desired, metav1.CreateOptions{})
			return err
		}
		if err != nil {
			return err
		}
		desired.SetResourceVersion(existing.GetResourceVersion())
		if prepareUpdate != nil {
			prepareUpdate(existing, desired)
		}
		_, err = update(ctx, desired, metav1.UpdateOptions{})
		return err
	})
}

func (k *k8sDriver) upsertSecret(ctx context.Context, secret *corev1.Secret) error {
	client := k.clientset.CoreV1().Secrets(k.namespace)
	return upsertResource(ctx, secret.Name, secret, client.Get, client.Create, client.Update, nil)
}

func (k *k8sDriver) upsertDeployment(ctx context.Context, deploy *appsv1.Deployment) error {
	client := k.clientset.AppsV1().Deployments(k.namespace)
	return upsertResource(ctx, deploy.Name, deploy, client.Get, client.Create, client.Update, nil)
}

func (k *k8sDriver) upsertService(ctx context.Context, svc *corev1.Service) error {
	client := k.clientset.CoreV1().Services(k.namespace)
	return upsertResource(ctx, svc.Name, svc, client.Get, client.Create, client.Update,
		func(existing, desired *corev1.Service) {
			if existing.Spec.ClusterIP != "" {
				desired.Spec.ClusterIP = existing.Spec.ClusterIP
			}
			if len(existing.Spec.ClusterIPs) > 0 {
				desired.Spec.ClusterIPs = append([]string(nil), existing.Spec.ClusterIPs...)
			}
		},
	)
}

func (k *k8sDriver) upsertNetworkPolicy(ctx context.Context, np *networkingv1.NetworkPolicy) error {
	client := k.clientset.NetworkingV1().NetworkPolicies(k.namespace)
	return upsertResource(ctx, np.Name, np, client.Get, client.Create, client.Update, nil)
}

func (k *k8sDriver) cleanupRemoved(ctx context.Context, desired map[string]controlplane.RunnerWorkload) error {
	opts := metav1.ListOptions{LabelSelector: k8sManagedSelector}

	if deploys, err := k.clientset.AppsV1().Deployments(k.namespace).List(ctx, opts); err == nil {
		for _, item := range deploys.Items {
			if _, ok := desired[item.Labels[k8sUpstreamLabel]]; !ok {
				if err := k.clientset.AppsV1().Deployments(k.namespace).Delete(ctx, item.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
					continue
				}
			}
		}
	}
	if svcs, err := k.clientset.CoreV1().Services(k.namespace).List(ctx, opts); err == nil {
		for _, item := range svcs.Items {
			if _, ok := desired[item.Labels[k8sUpstreamLabel]]; !ok {
				_ = k.clientset.CoreV1().Services(k.namespace).Delete(ctx, item.Name, metav1.DeleteOptions{})
			}
		}
	}
	if secrets, err := k.clientset.CoreV1().Secrets(k.namespace).List(ctx, opts); err == nil {
		for _, item := range secrets.Items {
			if _, ok := desired[item.Labels[k8sUpstreamLabel]]; !ok {
				_ = k.clientset.CoreV1().Secrets(k.namespace).Delete(ctx, item.Name, metav1.DeleteOptions{})
			}
		}
	}
	if nps, err := k.clientset.NetworkingV1().NetworkPolicies(k.namespace).List(ctx, opts); err == nil {
		for _, item := range nps.Items {
			if _, ok := desired[item.Labels[k8sUpstreamLabel]]; !ok {
				_ = k.clientset.NetworkingV1().NetworkPolicies(k.namespace).Delete(ctx, item.Name, metav1.DeleteOptions{})
			}
		}
	}
	return nil
}
