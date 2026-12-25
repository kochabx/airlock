#!/usr/bin/env bash
# Grafana MCP module (read-only metrics/datasources via grafana-mcp).

GRAFANA_MCP_REPO=${GRAFANA_MCP_REPO:-https://grafana-community.github.io/helm-charts}

mcp_grafana_meta() {
  printf '%s%-12s%s %s\n' "${C_CYAN:-}${C_BOLD:-}" "grafana" "${C_RESET:-}" "只读 Grafana MCP（需 Grafana URL 与 Viewer 令牌）"
}

mcp_grafana_prompt() {
  if [[ -z ${GRAFANA_URL:-} ]]; then
    read -rp 'Grafana URL（集群内 MCP Pod 可访问）: ' GRAFANA_URL
  fi
  [[ $GRAFANA_URL == http://* || $GRAFANA_URL == https://* ]] ||
    die 'Grafana URL 必须以 http:// 或 https:// 开头。'

  if [[ -z ${GRAFANA_VIEWER_TOKEN:-} ]]; then
    read -rsp 'Grafana Viewer 服务账户令牌: ' GRAFANA_VIEWER_TOKEN
    printf '\n'
  fi
  [[ -n ${GRAFANA_VIEWER_TOKEN:-} ]] || die 'Grafana 令牌不能为空。'
  export GRAFANA_URL GRAFANA_VIEWER_TOKEN
}

mcp_grafana_env() {
  local server_token
  server_token=$(kubectl -n mcp-system get secret grafana-mcp -o jsonpath='{.data.server-token}' | base64 -d)
  [[ -n $server_token ]] || die 'grafana-mcp Secret 缺少 server-token。'
  printf 'GRAFANA_MCP_TOKEN=%s\n' "$server_token"
}

mcp_grafana_seed_dir() {
  printf '%s\n' "$MCP_ROOT/grafana/seed"
}

mcp_grafana_preflight() {
  local mcp_dir="$DEPLOY_ROOT/mcp/grafana/k8s"
  local f
  for f in values.yaml networkpolicy.yaml httproute.yaml; do
    [[ -f "$mcp_dir/$f" ]] || die "缺少 Grafana MCP 所需文件：$mcp_dir/$f"
  done
}

mcp_grafana_k8s_install() {
  local mcp_dir="$DEPLOY_ROOT/mcp/grafana/k8s"
  local existing_deploy
  existing_deploy=$(kubectl -n mcp-system get deployment grafana-mcp --ignore-not-found -o name)

  log '安装 Grafana MCP'
  kubectl create namespace mcp-system --dry-run=client -o yaml | kubectl apply -f -
  printf '%s' "$GRAFANA_VIEWER_TOKEN" | kubectl -n mcp-system create secret generic grafana-mcp-backend \
    --from-file=token=/dev/stdin --dry-run=client -o yaml | kubectl apply -f -
  unset GRAFANA_VIEWER_TOKEN

  kubectl apply -f "$mcp_dir/networkpolicy.yaml"
  helm upgrade --install grafana-mcp grafana-mcp --kube-context "$EXPECTED_CONTEXT" \
    --repo "$GRAFANA_MCP_REPO" --version "${GRAFANA_CHART_VERSION:-0.41.0}" \
    --namespace mcp-system --create-namespace \
    --values "$mcp_dir/values.yaml" \
    --set-string grafana.url="${GRAFANA_URL:?设置 Grafana 实例地址}" \
    --set-string "allowedHosts.extra[0]=$MCP_GATEWAY_HOST" \
    --set-string "allowedHosts.extra[1]=${GRAFANA_MCP_AUTHORITY:-$MCP_GATEWAY_HOST}" \
    --wait --timeout 5m
  envsubst "\$MCP_GATEWAY_HOST" < "$mcp_dir/httproute.yaml" | kubectl apply -f -

  # The chart injects the backend token as an environment variable. Reload it on a rerun.
  if [[ -n $existing_deploy ]]; then
    kubectl -n mcp-system rollout restart deployment/grafana-mcp
    kubectl -n mcp-system rollout status deployment/grafana-mcp --timeout=5m
  fi
  check_mcp_route grafana-mcp

  local server_token
  server_token=$(kubectl -n mcp-system get secret grafana-mcp -o jsonpath='{.data.server-token}')
  [[ -n $server_token ]] || die 'grafana-mcp Secret 缺少 server-token。'
}

mcp_grafana_k8s_upgrade() {
  helm upgrade grafana-mcp grafana-mcp --kube-context "$EXPECTED_CONTEXT" -n mcp-system \
    --repo "$GRAFANA_MCP_REPO" --version "${GRAFANA_CHART_VERSION:-0.41.0}" --reuse-values --wait --timeout 5m
  check_mcp_route grafana-mcp
}

mcp_grafana_k8s_uninstall() {
  local crd
  log '卸载 Grafana MCP'
  crd=$(kubectl get crd httproutes.gateway.networking.k8s.io --ignore-not-found -o name)
  if [[ -n $crd ]]; then
    kubectl -n mcp-system delete httproute grafana-mcp --ignore-not-found
  fi
  uninstall_release grafana-mcp mcp-system
}
