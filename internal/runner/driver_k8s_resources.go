package runner

import (
	"fmt"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
)

func defaultHTTPTimeout() time.Duration {
	return 30 * time.Second
}

func (k *k8sDriver) buildSecret(w controlplane.RunnerWorkload, resName string,
	labels map[string]string, bridgeToken string) *corev1.Secret {
	secretData := make(map[string]string, len(w.Env)+2)
	maps.Copy(secretData, w.Env)
	secretData["HOME"] = "/tmp"
	if w.Port == 0 {
		secretData[k8sBridgeTokenKey] = bridgeToken
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        resName,
			Namespace:   k.namespace,
			Labels:      maps.Clone(labels),
			Annotations: map[string]string{k8sSpecHashAnnot: w.SpecHash},
		},
		Type:       corev1.SecretTypeOpaque,
		StringData: secretData,
	}
}

func (k *k8sDriver) buildDeployment(
	w controlplane.RunnerWorkload,
	resName, pinnedRef string,
	port int,
	meta controlplane.RunnerImageMeta,
	labels map[string]string,
) *appsv1.Deployment {
	runUID := parseNonRootUID(meta.User)
	tmpSize := resource.MustParse("64Mi")
	podSpec := corev1.PodSpec{
		AutomountServiceAccountToken: new(false),
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot: new(true),
			RunAsUser:    new(runUID),
			RunAsGroup:   new(runUID),
			FSGroup:      new(runUID),
			SeccompProfile: &corev1.SeccompProfile{
				Type: corev1.SeccompProfileTypeRuntimeDefault,
			},
		},
		Volumes: []corev1.Volume{
			{
				Name: "tmp",
				VolumeSource: corev1.VolumeSource{
					EmptyDir: &corev1.EmptyDirVolumeSource{
						Medium:    corev1.StorageMediumMemory,
						SizeLimit: &tmpSize,
					},
				},
			},
		},
	}
	if k.runtimeClassName != "" {
		podSpec.RuntimeClassName = ptr.To(k.runtimeClassName)
	}
	if len(k.imagePullSecrets) > 0 {
		podSpec.ImagePullSecrets = make([]corev1.LocalObjectReference, len(k.imagePullSecrets))
		for i, name := range k.imagePullSecrets {
			podSpec.ImagePullSecrets[i] = corev1.LocalObjectReference{Name: name}
		}
	}
	if w.Network == "host" {
		podSpec.HostNetwork = true
		podSpec.DNSPolicy = corev1.DNSClusterFirstWithHostNet
	}

	memMB := w.MemoryMB
	if memMB <= 0 {
		memMB = defaultContainerMemMB
	}
	cpus := w.CPUs
	if cpus <= 0 {
		cpus = defaultContainerCPUs
	}
	cpuMillis := int(cpus * 1000)

	mainContainer := corev1.Container{
		Name:  "mcp",
		Image: pinnedRef,
		Ports: []corev1.ContainerPort{
			{Name: "mcp", ContainerPort: int32(port)}, //nolint:gosec // Validated TCP port 1..65535.
		},
		EnvFrom: []corev1.EnvFromSource{
			{
				SecretRef: &corev1.SecretEnvSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: resName},
				},
			},
		},
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("50m"),
				corev1.ResourceMemory: resource.MustParse("64Mi"),
			},
			Limits: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse(fmt.Sprintf("%dm", cpuMillis)),
				corev1.ResourceMemory: resource.MustParse(fmt.Sprintf("%dMi", memMB)),
			},
		},
		SecurityContext: &corev1.SecurityContext{
			AllowPrivilegeEscalation: ptr.To(false),
			ReadOnlyRootFilesystem:   ptr.To(true),
			Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
		},
		VolumeMounts: []corev1.VolumeMount{
			{Name: "tmp", MountPath: "/tmp"},
		},
	}

	if w.Port == 0 {
		// stdio mode: inject airlock binary via initContainer and wrap entrypoint.
		podSpec.Volumes = append(podSpec.Volumes, corev1.Volume{
			Name:         "airlock-bin",
			VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
		})
		podSpec.InitContainers = []corev1.Container{
			{
				Name:    "inject-bridge",
				Image:   k.bridgeImage,
				Command: []string{"cp", "/usr/local/bin/airlock", "/airlock-bin/airlock"},
				SecurityContext: &corev1.SecurityContext{
					AllowPrivilegeEscalation: ptr.To(false),
					ReadOnlyRootFilesystem:   ptr.To(true),
					Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
				VolumeMounts: []corev1.VolumeMount{
					{Name: "airlock-bin", MountPath: "/airlock-bin"},
				},
			},
		}

		targetCmd := append([]string{}, meta.Entrypoint...)
		if len(w.Args) > 0 {
			targetCmd = append(targetCmd, w.Args...)
		} else {
			targetCmd = append(targetCmd, meta.Cmd...)
		}
		wrapped := []string{"/airlock-bin/airlock", "stdio-bridge", "--listen", ":8080", "--auth-token-env", k8sBridgeTokenKey, "--"}
		if len(targetCmd) > 0 {
			wrapped = append(wrapped, targetCmd...)
		}
		mainContainer.Command = wrapped
		mainContainer.Args = []string{}
		mainContainer.VolumeMounts = append(mainContainer.VolumeMounts, corev1.VolumeMount{
			Name:      "airlock-bin",
			MountPath: "/airlock-bin",
			ReadOnly:  true,
		})
		mainContainer.ReadinessProbe = &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				HTTPGet: &corev1.HTTPGetAction{
					Path: "/readyz",
					Port: intstr.FromString("mcp"),
				},
			},
			PeriodSeconds:    5,
			TimeoutSeconds:   3,
			FailureThreshold: 6,
		}
		mainContainer.LivenessProbe = &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				HTTPGet: &corev1.HTTPGetAction{
					Path: "/healthz",
					Port: intstr.FromString("mcp"),
				},
			},
			PeriodSeconds:  15,
			TimeoutSeconds: 3,
		}
	} else if len(w.Args) > 0 {
		mainContainer.Args = w.Args
	}

	if len(w.Mounts) > 0 {
		volNames := make(map[string]string, len(w.Mounts))
		for _, m := range w.Mounts {
			volKey := m.Kind + ":" + m.Name
			volName, ok := volNames[volKey]
			if !ok {
				volName = fmt.Sprintf("ext-vol-%d", len(volNames))
				volNames[volKey] = volName
				if m.Kind == "secret" {
					podSpec.Volumes = append(podSpec.Volumes, corev1.Volume{
						Name: volName,
						VolumeSource: corev1.VolumeSource{
							Secret: &corev1.SecretVolumeSource{
								SecretName:  m.Name,
								DefaultMode: ptr.To[int32](0o400),
							},
						},
					})
				} else {
					podSpec.Volumes = append(podSpec.Volumes, corev1.Volume{
						Name: volName,
						VolumeSource: corev1.VolumeSource{
							ConfigMap: &corev1.ConfigMapVolumeSource{
								LocalObjectReference: corev1.LocalObjectReference{Name: m.Name},
								DefaultMode:          ptr.To[int32](0o444),
							},
						},
					})
				}
			}
			mainContainer.VolumeMounts = append(mainContainer.VolumeMounts, corev1.VolumeMount{
				Name:      volName,
				MountPath: m.MountPath,
				ReadOnly:  true,
				SubPath:   m.Key,
			})
		}
	}

	podSpec.Containers = []corev1.Container{mainContainer}

	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      resName,
			Namespace: k.namespace,
			Labels:    maps.Clone(labels),
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To[int32](1),
			Selector: &metav1.LabelSelector{MatchLabels: maps.Clone(labels)},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      maps.Clone(labels),
					Annotations: map[string]string{k8sSpecHashAnnot: w.SpecHash},
				},
				Spec: podSpec,
			},
		},
	}
}

func (k *k8sDriver) buildService(resName string, port int, labels map[string]string) *corev1.Service {
	p := int32(port) //nolint:gosec // Validated TCP port 1..65535.
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      resName,
			Namespace: k.namespace,
			Labels:    maps.Clone(labels),
		},
		Spec: corev1.ServiceSpec{
			Selector: maps.Clone(labels),
			Ports: []corev1.ServicePort{
				{Name: "mcp", Port: p, TargetPort: intstr.FromInt32(p)},
			},
		},
	}
}

func (k *k8sDriver) buildNetworkPolicy(w controlplane.RunnerWorkload, resName string, port int,
	labels map[string]string) *networkingv1.NetworkPolicy {
	policyTypes := []networkingv1.PolicyType{
		networkingv1.PolicyTypeIngress,
		networkingv1.PolicyTypeEgress,
	}
	var egress []networkingv1.NetworkPolicyEgressRule
	switch w.Network {
	case "host":
		policyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
	case "isolated":
		udp := corev1.ProtocolUDP
		tcp := corev1.ProtocolTCP
		dnsPort := intstr.FromInt32(53)
		egress = []networkingv1.NetworkPolicyEgressRule{
			{
				To: []networkingv1.NetworkPolicyPeer{{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"kubernetes.io/metadata.name": "kube-system"},
					},
					PodSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"k8s-app": "kube-dns"},
					},
				}},
				Ports: []networkingv1.NetworkPolicyPort{
					{Port: &dnsPort, Protocol: &udp},
					{Port: &dnsPort, Protocol: &tcp},
				},
			},
			{
				To: []networkingv1.NetworkPolicyPeer{
					{
						IPBlock: &networkingv1.IPBlock{
							CIDR:   "0.0.0.0/0",
							Except: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"},
						},
					},
					{
						IPBlock: &networkingv1.IPBlock{
							CIDR:   "::/0",
							Except: []string{"fc00::/7", "fe80::/10", "::1/128", "fd00:ec2::254/128", "64:ff9b::/96"},
						},
					},
				},
			},
		}
		for _, raw := range w.EgressAllow {
			rule, err := controlplane.ParseEgressRule(raw)
			if err != nil {
				continue
			}
			entry := networkingv1.NetworkPolicyEgressRule{
				To: []networkingv1.NetworkPolicyPeer{
					{IPBlock: &networkingv1.IPBlock{CIDR: rule.CIDR}},
				},
			}
			if rule.Port > 0 {
				rp := intstr.FromInt32(int32(rule.Port)) //nolint:gosec // Validated TCP port 1..65535.
				entry.Ports = []networkingv1.NetworkPolicyPort{
					{Protocol: &tcp, Port: &rp},
				}
			}
			egress = append(egress, entry)
		}
	default:
		egress = []networkingv1.NetworkPolicyEgressRule{}
	}

	ingressPort := intstr.FromInt32(int32(port)) //nolint:gosec // Validated TCP port 1..65535.
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      resName,
			Namespace: k.namespace,
			Labels:    maps.Clone(labels),
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: maps.Clone(labels)},
			PolicyTypes: policyTypes,
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{
					From: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{"kubernetes.io/metadata.name": k.runnerNamespace},
							},
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{"app.kubernetes.io/component": "runner"},
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{{Port: &ingressPort}},
				},
			},
			Egress: egress,
		},
	}
}

func parseNonRootUID(user string) int64 {
	uidPart, _, _ := strings.Cut(strings.TrimSpace(user), ":")
	if n, err := strconv.ParseInt(uidPart, 10, 64); err == nil && n > 0 {
		return n
	}
	return 65532
}
