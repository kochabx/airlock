#!/usr/bin/env bash
# Install or uninstall the Gateway and both MCP servers. Run from the repository root.
set -euo pipefail
umask 077

mcp_dir=deploy/airlock-k8s/mcp-servers

usage() {
  cat <<'EOF'
用法: deploy/airlock-k8s/mcp-servers/install.sh [install|uninstall]

命令:
  install    安装 Envoy Gateway、MCP Gateway 和两个 MCP Server（默认）
  uninstall  卸载 MCP Server、MCP Gateway、Envoy Gateway 及相关 CRD
EOF
}

confirm_yes() {
  local reply
  read -rp "$1 [y/N]: " reply
  [[ "$reply" =~ ^[Yy]([Ee][Ss])?$ ]]
}

require_tools() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null || { echo "缺少命令：$tool" >&2; exit 1; }
  done
}

select_context() {
  local current_context
  current_context=$(command kubectl config current-context 2>/dev/null) || {
    echo 'kubeconfig 没有当前 context，请先执行 kubectl config use-context 并指定 NAME 列的值。' >&2
    exit 1
  }
  if [[ -z ${EXPECTED_CONTEXT:-} ]]; then
    read -rp "目标 Kubernetes context（NAME）[$current_context]，回车使用默认值: " EXPECTED_CONTEXT
    EXPECTED_CONTEXT=${EXPECTED_CONTEXT:-$current_context}
  fi
  if [[ "$EXPECTED_CONTEXT" != "$current_context" ]]; then
    printf '输入的 context 是 "%s"，当前 context 是 "%s"。请使用 NAME 列的完整名称。\n' "$EXPECTED_CONTEXT" "$current_context" >&2
    exit 1
  fi
  kubectl() { command kubectl --context "$EXPECTED_CONTEXT" "$@"; }
  export EXPECTED_CONTEXT
}

delete_namespace_if_empty() {
  local ns=$1 remaining
  kubectl get namespace "$ns" >/dev/null 2>&1 || return 0
  remaining=$(kubectl -n "$ns" get pods,deployments,statefulsets,daemonsets,jobs,cronjobs,services,pvc --no-headers 2>/dev/null || true)
  if [[ -z "$remaining" ]]; then
    kubectl delete namespace "$ns" --ignore-not-found
  else
    printf '命名空间 %s 仍有其他资源，已保留。\n' "$ns"
  fi
}

install_mcp() {
  [[ -x "$mcp_dir/gateway/certs.sh" ]] || { echo "请从仓库根目录运行。" >&2; exit 1; }
  require_tools kubectl helm openssl envsubst
  select_context

  export CERT_DIR="${CERT_DIR:-$PWD/.local/mcp/$EXPECTED_CONTEXT/certs}"
  export MCP_GATEWAY_CLASS=envoy-mcp
  export MCP_GATEWAY_HOST="${MCP_GATEWAY_HOST:-mcp.mcp-gateway.svc.cluster.local}"
  local envoy_version="${ENVOY_GATEWAY_VERSION:-v1.10.0}"

  kubectl get --raw=/version >/dev/null
  if [[ -z ${GRAFANA_URL:-} ]]; then
    read -rp 'Grafana URL（集群内 MCP Pod 可访问）: ' GRAFANA_URL
  fi
  if [[ $GRAFANA_URL != http://* && $GRAFANA_URL != https://* ]]; then
    echo 'Grafana URL 必须以 http:// 或 https:// 开头。' >&2
    exit 1
  fi
  read -rsp 'Grafana Viewer 服务账户令牌: ' grafana_viewer_token
  printf '\n'
  [[ -n $grafana_viewer_token ]] || { echo 'Grafana 令牌不能为空。' >&2; exit 1; }

  local existing_tls
  existing_tls=$(kubectl -n mcp-gateway get secret mcp-gateway-tls --ignore-not-found -o name)
  if [[ -n "$existing_tls" &&
        ! -s "$CERT_DIR/mcp-gateway.key" ]]; then
    echo "Gateway 已有证书，请把 CERT_DIR 指向原有签发目录后重试。" >&2
    exit 1
  fi

  echo '安装 CRD 和 Envoy Gateway'
  local crd_dir gateway_api=true existing_gateway_crd
  crd_dir=$(mktemp -d)
  trap 'rm -rf "${crd_dir:-}"' EXIT
  existing_gateway_crd=$(kubectl get crd gateways.gateway.networking.k8s.io --ignore-not-found -o name)
  if [[ -n "$existing_gateway_crd" ]]; then
    if ! kubectl explain gateway.spec.tls.frontend --api-version=gateway.networking.k8s.io/v1 >/dev/null ||
       ! kubectl explain httproute.spec.rules.timeouts --api-version=gateway.networking.k8s.io/v1 >/dev/null; then
      echo '现有 Gateway API CRD 缺少所需字段。请先按集群平台的流程升级，再重试。' >&2
      exit 1
    fi
    gateway_api=false
  fi

  helm pull oci://docker.io/envoyproxy/gateway-crds-helm \
    --version "$envoy_version" -d "$crd_dir"
  helm template eg-crds "$crd_dir"/gateway-crds-helm-*.tgz \
    --set "crds.gatewayAPI.enabled=$gateway_api" --set crds.envoyGateway.enabled=true \
    | kubectl apply --server-side -f -
  kubectl wait --for=condition=Established --timeout=2m \
    crd/gateways.gateway.networking.k8s.io crd/gatewayclasses.gateway.networking.k8s.io \
    crd/httproutes.gateway.networking.k8s.io crd/envoyproxies.gateway.envoyproxy.io
  helm upgrade --install eg oci://docker.io/envoyproxy/gateway-helm \
    --kube-context "$EXPECTED_CONTEXT" --version "$envoy_version" \
    -n envoy-gateway-system --create-namespace --set crds.enabled=false --wait --timeout 5m
  kubectl apply -f "${ENVOY_PROXY_MANIFEST:-$mcp_dir/gateway/envoy-gateway.yaml}"
  kubectl wait gatewayclass/envoy-mcp --for=condition=Accepted --timeout=2m

  echo '签发证书并安装 MCP Gateway'
  "$mcp_dir/gateway/certs.sh" all
  envsubst "\$MCP_GATEWAY_CLASS \$MCP_GATEWAY_HOST" < "$mcp_dir/gateway/gateway.yaml" | kubectl apply -f -
  kubectl -n mcp-gateway wait gateway/mcp --for=condition=Programmed --timeout=5m

  echo '安装 Kubernetes MCP'
  kubectl create namespace mcp-system --dry-run=client -o yaml | kubectl apply -f -
  kubectl apply -f deploy/airlock-k8s/mcp-servers/kubernetes/rbac.yaml
  kubectl apply -f deploy/airlock-k8s/mcp-servers/kubernetes/networkpolicy.yaml
  kubectl -n mcp-system create configmap kubernetes-mcp-connection \
    --from-file=kubeconfig=deploy/airlock-k8s/mcp-servers/kubernetes/kubeconfig.yaml \
    --dry-run=client -o yaml | kubectl apply -f -

  helm upgrade --install kubernetes-mcp oci://ghcr.io/containers/charts/kubernetes-mcp-server \
    --kube-context "$EXPECTED_CONTEXT" \
    --namespace mcp-system --create-namespace \
    --version "${K8S_CHART_VERSION:-0.1.3}" \
    --set-string fullnameOverride=kubernetes-mcp \
    --set-string image.version="${K8S_IMAGE_VERSION:-v0.1.3}" \
    --set replicaCount=2 \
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

  envsubst "\$MCP_GATEWAY_HOST" < deploy/airlock-k8s/mcp-servers/kubernetes/httproute.yaml | kubectl apply -f -

  echo '安装 Grafana MCP'
  printf '%s' "$grafana_viewer_token" | kubectl -n mcp-system create secret generic grafana-mcp-backend \
    --from-file=token=/dev/stdin --dry-run=client -o yaml | kubectl apply -f -
  unset grafana_viewer_token
  kubectl apply -f deploy/airlock-k8s/mcp-servers/grafana/networkpolicy.yaml
  helm upgrade --install grafana-mcp grafana-mcp --kube-context "$EXPECTED_CONTEXT" \
    --repo https://grafana-community.github.io/helm-charts --version 0.41.0 \
    --namespace mcp-system --create-namespace \
    --values examples/kubernetes/mcp/grafana-values.yaml \
    --set-string grafana.url="${GRAFANA_URL:?设置 Grafana 实例地址}" \
    --set-string "allowedHosts.extra[0]=$MCP_GATEWAY_HOST" \
    --set-string "allowedHosts.extra[1]=${GRAFANA_MCP_AUTHORITY:-$MCP_GATEWAY_HOST}" \
    --wait --timeout 5m
  envsubst "\$MCP_GATEWAY_HOST" < deploy/airlock-k8s/mcp-servers/grafana/httproute.yaml | kubectl apply -f -

  # The chart injects the backend token as an environment variable. Reload it on a rerun.
  kubectl -n mcp-system rollout restart deployment/grafana-mcp
  kubectl -n mcp-system rollout status deployment/grafana-mcp --timeout=5m
  kubectl -n mcp-system wait httproute/kubernetes-mcp httproute/grafana-mcp \
    --for='jsonpath={.status.parents[0].conditions[?(@.type=="Accepted")].status}=True' --timeout=2m
  kubectl -n mcp-system wait httproute/kubernetes-mcp httproute/grafana-mcp \
    --for='jsonpath={.status.parents[0].conditions[?(@.type=="ResolvedRefs")].status}=True' --timeout=2m
  test -n "$(kubectl -n mcp-system get secret grafana-mcp -o jsonpath='{.data.server-token}')"
  printf 'Gateway 和两个 MCP 路由已就绪。证书目录：%s\n' "$CERT_DIR"
}

uninstall_mcp() {
  [[ -d "$mcp_dir" ]] || { echo "请从仓库根目录运行。" >&2; exit 1; }
  require_tools kubectl helm
  select_context

  if [[ "${SKIP_CONFIRM:-0}" != "1" ]]; then
    if ! confirm_yes "确认从集群 $EXPECTED_CONTEXT 卸载 MCP Server、MCP Gateway、Envoy Gateway 及相关 CRD？"; then
      echo '已取消卸载。'
      return 0
    fi
  fi

  echo '卸载 Kubernetes MCP 和 Grafana MCP'
  if kubectl get crd httproutes.gateway.networking.k8s.io >/dev/null 2>&1; then
    kubectl -n mcp-system delete httproute kubernetes-mcp grafana-mcp --ignore-not-found
  fi
  if helm status grafana-mcp --kube-context "$EXPECTED_CONTEXT" -n mcp-system >/dev/null 2>&1; then
    helm uninstall grafana-mcp --kube-context "$EXPECTED_CONTEXT" -n mcp-system --wait --timeout 5m
  fi
  if helm status kubernetes-mcp --kube-context "$EXPECTED_CONTEXT" -n mcp-system >/dev/null 2>&1; then
    helm uninstall kubernetes-mcp --kube-context "$EXPECTED_CONTEXT" -n mcp-system --wait --timeout 5m
  fi
  kubectl -n mcp-system delete networkpolicy kubernetes-mcp-only-mcp-gateway grafana-mcp-only-mcp-gateway --ignore-not-found
  kubectl -n mcp-system delete secret grafana-mcp-backend grafana-mcp --ignore-not-found
  kubectl -n mcp-system delete configmap kubernetes-mcp-connection --ignore-not-found
  kubectl -n mcp-system delete serviceaccount k8s-ro --ignore-not-found
  kubectl delete clusterrolebinding mcp-readonly --ignore-not-found
  kubectl delete clusterrole mcp-readonly --ignore-not-found
  delete_namespace_if_empty mcp-system

  echo '卸载 MCP Gateway'
  if kubectl get crd gateways.gateway.networking.k8s.io >/dev/null 2>&1; then
    kubectl -n mcp-gateway delete gateway mcp --ignore-not-found --wait=true --timeout=2m
  fi
  kubectl -n mcp-gateway delete service mcp --ignore-not-found
  kubectl -n mcp-gateway delete secret mcp-gateway-tls --ignore-not-found
  kubectl -n mcp-gateway delete configmap airlock-client-ca --ignore-not-found
  if kubectl get crd gatewayclasses.gateway.networking.k8s.io >/dev/null 2>&1; then
    kubectl delete gatewayclass envoy-mcp --ignore-not-found
  fi
  if kubectl get crd envoyproxies.gateway.envoyproxy.io >/dev/null 2>&1; then
    kubectl -n envoy-gateway-system delete envoyproxy mcp-gateway --ignore-not-found
  fi
  delete_namespace_if_empty mcp-gateway

  echo '卸载 Envoy Gateway'
  if helm status eg --kube-context "$EXPECTED_CONTEXT" -n envoy-gateway-system >/dev/null 2>&1; then
    helm uninstall eg --kube-context "$EXPECTED_CONTEXT" -n envoy-gateway-system --wait --timeout 5m
  fi
  delete_namespace_if_empty envoy-gateway-system

  echo '清理 Envoy Gateway 与 Gateway API CRD'
  local -a eg_crds gw_crds
  mapfile -t eg_crds < <(kubectl get crd -o name 2>/dev/null | grep -E '\.gateway\.envoyproxy\.io$' || true)
  if ((${#eg_crds[@]})); then
    kubectl delete "${eg_crds[@]}" --ignore-not-found
  fi

  mapfile -t gw_crds < <(kubectl get crd -o name 2>/dev/null | grep -E '\.gateway\.networking\.k8s\.io$' || true)
  if ((${#gw_crds[@]})); then
    local remaining_gw
    remaining_gw=$(kubectl get gateway,gatewayclass -A --no-headers 2>/dev/null || true)
    if [[ -z "$remaining_gw" ]]; then
      kubectl delete "${gw_crds[@]}" --ignore-not-found
    else
      echo '集群中仍有其他 Gateway 资源，已保留 Gateway API CRD。'
    fi
  fi
}

main() {
  local cmd=${1:-install}
  if [[ $# -gt 1 ]]; then
    usage >&2
    exit 1
  fi
  case "$cmd" in
    install) install_mcp ;;
    uninstall) uninstall_mcp ;;
    -h|--help|help) usage ;;
    *) usage >&2; exit 1 ;;
  esac
}

main "$@"
