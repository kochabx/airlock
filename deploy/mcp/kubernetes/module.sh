#!/usr/bin/env bash
# Kubernetes MCP module (read-only cluster inspection via kubernetes-mcp-server).

KUBERNETES_MCP_CHART=${KUBERNETES_MCP_CHART:-oci://ghcr.io/containers/charts/kubernetes-mcp-server}

mcp_kubernetes_meta() {
  printf '%s%-12s%s %s\n' "${C_CYAN:-}${C_BOLD:-}" "kubernetes" "${C_RESET:-}" "只读 Kubernetes MCP（别名: k8s）"
}

mcp_kubernetes_prompt() {
  return 0
}

mcp_kubernetes_env() {
  return 0
}

mcp_kubernetes_seed_dir() {
  printf '%s\n' "$MCP_ROOT/kubernetes/seed"
}

mcp_kubernetes_preflight() {
  local mcp_dir="$DEPLOY_ROOT/mcp/kubernetes/k8s"
  local f
  for f in rbac.yaml networkpolicy.yaml kubeconfig.yaml httproute.yaml; do
    [[ -f "$mcp_dir/$f" ]] || die "缺少 Kubernetes MCP 所需文件：$mcp_dir/$f"
  done
}

mcp_kubernetes_k8s_install() {
  local mcp_dir="$DEPLOY_ROOT/mcp/kubernetes/k8s"
  local replicas=2
  [[ ${SINGLE_NODE:-false} == true ]] && replicas=1

  log '安装 Kubernetes MCP'
  kubectl create namespace mcp-system --dry-run=client -o yaml | kubectl apply -f -
  kubectl apply -f "$mcp_dir/rbac.yaml"
  kubectl apply -f "$mcp_dir/networkpolicy.yaml"
  kubectl -n mcp-system create configmap kubernetes-mcp-connection \
    --from-file=kubeconfig="$mcp_dir/kubeconfig.yaml" \
    --dry-run=client -o yaml | kubectl apply -f -

  helm upgrade --install kubernetes-mcp "$KUBERNETES_MCP_CHART" \
    --kube-context "$EXPECTED_CONTEXT" \
    --namespace mcp-system --create-namespace \
    --version "${K8S_CHART_VERSION:-0.1.3}" \
    --set-string fullnameOverride=kubernetes-mcp \
    --set-string image.version="${K8S_IMAGE_VERSION:-v0.1.3}" \
    --set replicaCount="$replicas" \
    --set ingress.enabled=false \
    --set service.type=ClusterIP --set service.port=8080 \
    --set serviceAccount.create=false --set serviceAccount.automountToken=true --set-string serviceAccount.name=k8s-ro --set rbac.create=false \
    --set config.stateless=true --set config.read_only=true \
    --set-string config.cluster_auth_mode=kubeconfig \
    --set-string config.kubeconfig=/etc/mcp-connection/kubeconfig \
    --set-json 'config.denied_resources=[{"group":"","version":"v1","kind":"Secret"}]' \
    --set-json 'extraVolumes=[{"name":"connection","configMap":{"name":"kubernetes-mcp-connection"}},{"name":"api-ca","configMap":{"name":"kube-root-ca.crt"}}]' \
    --set-json 'extraVolumeMounts=[{"name":"connection","mountPath":"/etc/mcp-connection","readOnly":true},{"name":"api-ca","mountPath":"/etc/mcp-api-ca","readOnly":true}]' \
    --set resources.requests.cpu=100m --set resources.requests.memory=128Mi \
    --set resources.limits.cpu=500m --set resources.limits.memory=512Mi \
    --wait --timeout 5m

  envsubst "\$MCP_GATEWAY_HOST" < "$mcp_dir/httproute.yaml" | kubectl apply -f -
  check_mcp_route kubernetes-mcp
}

mcp_kubernetes_k8s_upgrade() {
  local -a chart_flags=()
  if [[ -n ${K8S_IMAGE_VERSION:-} ]]; then
    chart_flags=(--set-string "image.version=$K8S_IMAGE_VERSION")
  fi
  helm upgrade kubernetes-mcp "$KUBERNETES_MCP_CHART" \
    --kube-context "$EXPECTED_CONTEXT" -n mcp-system \
    --version "${K8S_CHART_VERSION:-0.1.3}" --reuse-values "${chart_flags[@]}" --wait --timeout 5m
  check_mcp_route kubernetes-mcp
}

mcp_kubernetes_k8s_uninstall() {
  local crd
  log '卸载 Kubernetes MCP'
  crd=$(kubectl get crd httproutes.gateway.networking.k8s.io --ignore-not-found -o name)
  if [[ -n $crd ]]; then
    kubectl -n mcp-system delete httproute kubernetes-mcp --ignore-not-found
  fi
  uninstall_release kubernetes-mcp mcp-system
  kubectl delete clusterrolebinding mcp-readonly --ignore-not-found
  kubectl delete clusterrole mcp-readonly --ignore-not-found
}
