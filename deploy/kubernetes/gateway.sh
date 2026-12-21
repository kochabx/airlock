#!/usr/bin/env bash
# Envoy Gateway + MCP Gateway lifecycle for k8s target.

ENVOY_CHART=${ENVOY_CHART:-oci://docker.io/envoyproxy/gateway-helm}
ENVOY_CRDS_CHART=${ENVOY_CRDS_CHART:-oci://docker.io/envoyproxy/gateway-crds-helm}

uninstall_release() {
  local name=$1 namespace=$2 release list_help
  local -a list_flags=()
  list_help=$(helm list --help) || die '无法读取 Helm list 支持的参数。'
  # Helm 3 needs --all; Helm 4 lists all statuses by default.
  if [[ $list_help =~ (^|[[:space:]])--all[[:space:]] ]]; then
    list_flags+=(--all)
  fi
  release=$(helm list "${list_flags[@]}" --short --filter "^$name$" \
    --kube-context "$EXPECTED_CONTEXT" -n "$namespace") ||
    die "无法查询命名空间 $namespace 中的 Helm release $name，卸载已停止。"
  if [[ -n $release ]]; then
    helm uninstall "$name" --kube-context "$EXPECTED_CONTEXT" -n "$namespace" --wait --timeout 5m
  fi
}

check_mcp_route() {
  local route=$1 condition status deadline=$((SECONDS + 120))
  for condition in Accepted ResolvedRefs; do
    while true; do
      status=$(kubectl -n mcp-system get "httproute/$route" \
        -o jsonpath="{.status.parents[*].conditions[?(@.type==\"$condition\")].status}" 2>/dev/null || true)
      if [[ " $status " == *" True "* ]]; then
        break
      fi
      if (( SECONDS >= deadline )); then
        die "等待 httproute/$route 条件 $condition=True 超时（当前状态：${status:-未就绪}）。"
      fi
      sleep 2
    done
  done
  ok "HTTPRoute $route 已就绪（Accepted & ResolvedRefs）"
}

deploy_envoy() (
  log '应用 CRD 并部署 Envoy Gateway'
  local mode=$1 envoy_version=${ENVOY_GATEWAY_VERSION:-v1.10.0}
  local gateway_dir="$DEPLOY_ROOT/kubernetes/mcp/gateway"
  local crd_dir gateway_api=true existing_gateway_crd
  local -a helm_flags=(--reuse-values)
  if [[ $mode == install ]]; then
    helm_flags=(--install --create-namespace)
  fi
  crd_dir=$(mktemp -d)
  trap 'rm -rf "${crd_dir:-}"' EXIT
  existing_gateway_crd=$(kubectl get crd gateways.gateway.networking.k8s.io --ignore-not-found -o name)
  if [[ -n "$existing_gateway_crd" ]]; then
    if ! kubectl explain gateway.spec.tls.frontend --api-version=gateway.networking.k8s.io/v1 >/dev/null ||
       ! kubectl explain httproute.spec.rules.timeouts --api-version=gateway.networking.k8s.io/v1 >/dev/null; then
      die '现有 Gateway API CRD 缺少所需字段。请先按集群平台的流程升级，再重试。'
    fi
    gateway_api=false
  fi

  helm pull "$ENVOY_CRDS_CHART" --version "$envoy_version" -d "$crd_dir"
  helm template eg-crds "$crd_dir"/gateway-crds-helm-*.tgz \
    --set "crds.gatewayAPI.enabled=$gateway_api" --set crds.envoyGateway.enabled=true \
    | kubectl apply --server-side -f -
  kubectl wait --for=condition=Established --timeout=2m \
    crd/gateways.gateway.networking.k8s.io crd/gatewayclasses.gateway.networking.k8s.io \
    crd/httproutes.gateway.networking.k8s.io crd/envoyproxies.gateway.envoyproxy.io
  helm upgrade eg "$ENVOY_CHART" "${helm_flags[@]}" \
    --kube-context "$EXPECTED_CONTEXT" --version "$envoy_version" \
    -n envoy-gateway-system --set crds.enabled=false --wait --timeout 5m
  if [[ $mode == install || -n ${ENVOY_PROXY_MANIFEST:-} ]]; then
    kubectl apply -f "${ENVOY_PROXY_MANIFEST:-$gateway_dir/envoy-gateway.yaml}"
  fi
  kubectl wait gatewayclass/envoy-mcp --for=condition=Accepted --timeout=2m
)

install_gateway() {
  local certs="$DEPLOY_ROOT/kubernetes/pki/certs.sh"
  local gateway_dir="$DEPLOY_ROOT/kubernetes/mcp/gateway"
  export MCP_GATEWAY_CLASS=${MCP_GATEWAY_CLASS:-envoy-mcp}

  local existing_tls
  existing_tls=$(kubectl -n mcp-gateway get secret mcp-gateway-tls --ignore-not-found -o name)
  if [[ -n "$existing_tls" && ! -s "$CERT_DIR/mcp-gateway.key" ]]; then
    die 'Gateway 已有证书，请把 CERT_DIR 指向原有签发目录后重试。'
  fi

  deploy_envoy install

  log '签发证书并安装 MCP Gateway'
  "$certs" all
  envsubst "\$MCP_GATEWAY_CLASS \$MCP_GATEWAY_HOST" < "$gateway_dir/gateway.yaml" | kubectl apply -f -
  kubectl -n mcp-gateway wait gateway/mcp --for=condition=Programmed --timeout=5m
}

uninstall_gateway() {
  local crd
  log '卸载 MCP Gateway'
  crd=$(kubectl get crd gateways.gateway.networking.k8s.io --ignore-not-found -o name)
  if [[ -n $crd ]]; then
    kubectl -n mcp-gateway delete gateway mcp --ignore-not-found --wait=true --timeout=2m
  fi
  crd=$(kubectl get crd gatewayclasses.gateway.networking.k8s.io --ignore-not-found -o name)
  if [[ -n $crd ]]; then
    kubectl delete gatewayclass envoy-mcp --ignore-not-found
  fi
  crd=$(kubectl get crd envoyproxies.gateway.envoyproxy.io --ignore-not-found -o name)
  if [[ -n $crd ]]; then
    kubectl -n envoy-gateway-system delete envoyproxy mcp-gateway --ignore-not-found
  fi
  log '卸载 Envoy Gateway'
  uninstall_release eg envoy-gateway-system
}
