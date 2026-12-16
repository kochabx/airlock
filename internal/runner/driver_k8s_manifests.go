package runner

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/kochabx/airlock/internal/broker/controlplane"
)

func (k *k8sDriver) buildSecretManifest(w controlplane.RunnerWorkload, resName string, labels map[string]string, bridgeToken string) map[string]any {
	secretData := make(map[string]string, len(w.Env)+2)
	maps.Copy(secretData, w.Env)
	secretData["HOME"] = "/tmp"
	if w.Port == 0 {
		secretData[k8sBridgeTokenKey] = bridgeToken
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"name":        resName,
			"namespace":   k.namespace,
			"labels":      labels,
			"annotations": map[string]string{k8sSpecHashAnnot: w.SpecHash},
		},
		"type":       "Opaque",
		"stringData": secretData,
	}
}

func (k *k8sDriver) buildFilesSecretManifest(w controlplane.RunnerWorkload, resName string, labels map[string]string) map[string]any {
	stringData := make(map[string]string, len(w.Files))
	for i, p := range slices.Sorted(maps.Keys(w.Files)) {
		stringData[fmt.Sprintf("f%d", i)] = w.Files[p]
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"name":        resName + "-files",
			"namespace":   k.namespace,
			"labels":      labels,
			"annotations": map[string]string{k8sSpecHashAnnot: w.SpecHash},
		},
		"type":       "Opaque",
		"stringData": stringData,
	}
}

func (k *k8sDriver) buildDeploymentManifest(
	w controlplane.RunnerWorkload,
	resName, pinnedRef string,
	port int,
	meta controlplane.RunnerImageMeta,
	labels map[string]string,
) map[string]any {
	runUID := parseNonRootUID(meta.User)
	podSpec := map[string]any{
		"automountServiceAccountToken": false,
		"securityContext": map[string]any{
			"runAsNonRoot": true,
			"runAsUser":    runUID,
			"runAsGroup":   runUID,
			"fsGroup":      runUID,
			"seccompProfile": map[string]any{
				"type": "RuntimeDefault",
			},
		},
		"volumes": []map[string]any{
			{
				"name":     "tmp",
				"emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "64Mi"},
			},
		},
	}
	if k.runtimeClassName != "" {
		podSpec["runtimeClassName"] = k.runtimeClassName
	}
	if w.Network == "host" {
		podSpec["hostNetwork"] = true
		podSpec["dnsPolicy"] = "ClusterFirstWithHostNet"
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

	mainContainer := map[string]any{
		"name":  "mcp",
		"image": pinnedRef,
		"ports": []map[string]any{{"name": "mcp", "containerPort": port}},
		"envFrom": []map[string]any{
			{"secretRef": map[string]any{"name": resName}},
		},
		"resources": map[string]any{
			"requests": map[string]string{"cpu": "50m", "memory": "64Mi"},
			"limits":   map[string]string{"cpu": fmt.Sprintf("%dm", cpuMillis), "memory": fmt.Sprintf("%dMi", memMB)},
		},
		"securityContext": map[string]any{
			"allowPrivilegeEscalation": false,
			"readOnlyRootFilesystem":   true,
			"capabilities":             map[string]any{"drop": []string{"ALL"}},
		},
		"volumeMounts": []map[string]any{
			{"name": "tmp", "mountPath": "/tmp"},
		},
	}

	if len(w.Files) > 0 {
		vols := podSpec["volumes"].([]map[string]any)
		vols = append(vols, map[string]any{
			"name": "secret-files",
			"secret": map[string]any{
				"secretName":  resName + "-files",
				"defaultMode": 0o440,
			},
		})
		podSpec["volumes"] = vols

		mounts := mainContainer["volumeMounts"].([]map[string]any)
		for i, p := range slices.Sorted(maps.Keys(w.Files)) {
			mounts = append(mounts, map[string]any{
				"name":      "secret-files",
				"mountPath": p,
				"subPath":   fmt.Sprintf("f%d", i),
				"readOnly":  true,
			})
		}
		mainContainer["volumeMounts"] = mounts
	}

	if w.Port == 0 {
		// stdio mode: inject airlock binary via initContainer and wrap entrypoint.
		vols := podSpec["volumes"].([]map[string]any)
		vols = append(vols, map[string]any{"name": "airlock-bin", "emptyDir": map[string]any{}})
		podSpec["volumes"] = vols

		podSpec["initContainers"] = []map[string]any{
			{
				"name":    "inject-bridge",
				"image":   k.bridgeImage,
				"command": []string{"cp", "/usr/local/bin/airlock", "/airlock-bin/airlock"},
				"securityContext": map[string]any{
					"allowPrivilegeEscalation": false,
					"readOnlyRootFilesystem":   true,
					"capabilities":             map[string]any{"drop": []string{"ALL"}},
				},
				"volumeMounts": []map[string]any{
					{"name": "airlock-bin", "mountPath": "/airlock-bin"},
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
		mainContainer["command"] = wrapped
		mainContainer["args"] = []string{}
		mounts := mainContainer["volumeMounts"].([]map[string]any)
		mounts = append(mounts, map[string]any{"name": "airlock-bin", "mountPath": "/airlock-bin", "readOnly": true})
		mainContainer["volumeMounts"] = mounts
		mainContainer["readinessProbe"] = map[string]any{
			"httpGet":          map[string]any{"path": "/readyz", "port": "mcp"},
			"periodSeconds":    5,
			"timeoutSeconds":   3,
			"failureThreshold": 6,
		}
		mainContainer["livenessProbe"] = map[string]any{
			"httpGet":        map[string]any{"path": "/healthz", "port": "mcp"},
			"periodSeconds":  15,
			"timeoutSeconds": 3,
		}
	} else if len(w.Args) > 0 {
		mainContainer["args"] = w.Args
	}

	podSpec["containers"] = []map[string]any{mainContainer}

	return map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      resName,
			"namespace": k.namespace,
			"labels":    labels,
		},
		"spec": map[string]any{
			"replicas": 1,
			"selector": map[string]any{"matchLabels": labels},
			"template": map[string]any{
				"metadata": map[string]any{
					"labels":      labels,
					"annotations": map[string]string{k8sSpecHashAnnot: w.SpecHash},
				},
				"spec": podSpec,
			},
		},
	}
}

func (k *k8sDriver) buildServiceManifest(resName string, port int, labels map[string]string) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata": map[string]any{
			"name":      resName,
			"namespace": k.namespace,
			"labels":    labels,
		},
		"spec": map[string]any{
			"selector": labels,
			"ports": []map[string]any{
				{"name": "mcp", "port": port, "targetPort": port},
			},
		},
	}
}

func (k *k8sDriver) buildNetworkPolicyManifest(w controlplane.RunnerWorkload, resName string, port int, labels map[string]string) map[string]any {
	policyTypes := []string{"Ingress", "Egress"}
	var egress []map[string]any
	switch w.Network {
	case "host":
		policyTypes = []string{"Ingress"}
	case "isolated":
		egress = []map[string]any{
			{
				"ports": []map[string]any{
					{"port": 53, "protocol": "UDP"},
					{"port": 53, "protocol": "TCP"},
				},
			},
			{
				"to": []map[string]any{
					{
						"ipBlock": map[string]any{
							"cidr":   "0.0.0.0/0",
							"except": []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"},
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
			entry := map[string]any{
				"to": []map[string]any{
					{"ipBlock": map[string]any{"cidr": rule.CIDR}},
				},
			}
			if rule.Port > 0 {
				entry["ports"] = []map[string]any{
					{"protocol": "TCP", "port": rule.Port},
				}
			}
			egress = append(egress, entry)
		}
	default:
		egress = []map[string]any{}
	}
	npSpec := map[string]any{
		"podSelector": map[string]any{"matchLabels": labels},
		"policyTypes": policyTypes,
		"ingress": []map[string]any{
			{
				"from": []map[string]any{
					{
						"namespaceSelector": map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": k.runnerNamespace}},
						"podSelector":       map[string]any{"matchLabels": map[string]string{"app.kubernetes.io/component": "runner"}},
					},
				},
				"ports": []map[string]any{{"port": port}},
			},
		},
	}
	if egress != nil {
		npSpec["egress"] = egress
	}
	return map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata": map[string]any{
			"name":      resName,
			"namespace": k.namespace,
			"labels":    labels,
		},
		"spec": npSpec,
	}
}

func parseNonRootUID(user string) int64 {
	uidPart, _, _ := strings.Cut(strings.TrimSpace(user), ":")
	if n, err := strconv.ParseInt(uidPart, 10, 64); err == nil && n > 0 {
		return n
	}
	return 65532
}
