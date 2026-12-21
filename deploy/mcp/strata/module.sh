#!/usr/bin/env bash
# Strata MCP module (file archival & query MCP from https://github.com/kochabx/strata.git).

STRATA_REPO=${STRATA_REPO:-https://github.com/kochabx/strata.git}
STRATA_REF=${STRATA_REF:-main}

mcp_strata_meta() {
  printf '%s%-12s%s %s\n' "${C_CYAN:-}${C_BOLD:-}" "strata" "${C_RESET:-}" "Strata 文件检索/归档 MCP（kochabx/strata）"
}

mcp_strata_prompt() {
  if [[ -z ${STRATA_MODE:-} ]]; then
    if [[ ${AUTO_YES:-false} == true ]]; then
      STRATA_MODE=online
    else
      read -rp 'Strata 运行模式 online（仅在线查询）/ hybrid（带 PG+S3 归档） [online]: ' STRATA_MODE
      STRATA_MODE=${STRATA_MODE:-online}
    fi
  fi
  case "$STRATA_MODE" in
    online|hybrid) ;;
    *) die 'Strata 模式请输入 online 或 hybrid。' ;;
  esac

  if [[ -z ${STRATA_HOST_PATH:-} ]]; then
    if [[ ${AUTO_YES:-false} == true ]]; then
      STRATA_HOST_PATH=/data/log
    else
      read -rp 'Strata Agent 节点日志目录（hostPath） [/data/log]: ' STRATA_HOST_PATH
      STRATA_HOST_PATH=${STRATA_HOST_PATH:-/data/log}
    fi
  fi

  if [[ $STRATA_MODE == hybrid && -z ${STRATA_VALUES_FILE:-} && ${AUTO_YES:-false} != true ]]; then
    read -rp 'Strata 自定义 values 文件路径（hybrid 模式建议提供，留空使用默认）: ' STRATA_VALUES_FILE
  fi
  if [[ -n ${STRATA_VALUES_FILE:-} && ! -f ${STRATA_VALUES_FILE} ]]; then
    die "找不到 Strata values 文件：${STRATA_VALUES_FILE}"
  fi
  export STRATA_MODE STRATA_HOST_PATH STRATA_VALUES_FILE
}

mcp_strata_env() {
  local token
  token=$(kubectl -n mcp-system get secret strata -o jsonpath='{.data.API_TOKEN}' | base64 -d)
  [[ -n $token ]] || die 'mcp-system/strata Secret 缺少 API_TOKEN。'
  printf 'STRATA_MCP_TOKEN=%s\n' "$token"
}

mcp_strata_seed_dir() {
  printf '%s\n' "$MCP_ROOT/strata/seed"
}

_strata_resolve_chart() {
  if [[ -n ${STRATA_CHART_DIR:-} ]]; then
    [[ -f "$STRATA_CHART_DIR/Chart.yaml" ]] || die "找不到 Strata Chart：$STRATA_CHART_DIR/Chart.yaml"
    printf '%s\n' "$STRATA_CHART_DIR"
    return 0
  fi
  require_tools git
  local clone_dir="$work_dir/strata-repo"
  if [[ ! -f "$clone_dir/charts/Chart.yaml" ]]; then
    rm -rf "$clone_dir"
    log "拉取 Strata Helm Chart（$STRATA_REPO @ $STRATA_REF）" >&2
    git clone --depth 1 --branch "$STRATA_REF" "$STRATA_REPO" "$clone_dir" >/dev/null
  fi
  [[ -f "$clone_dir/charts/Chart.yaml" ]] || die "仓库 $STRATA_REPO 中缺少 charts/Chart.yaml"
  printf '%s\n' "$clone_dir/charts"
}

_strata_ensure_secret() {
  local existing cluster_token api_token env_file
  existing=$(kubectl -n mcp-system get secret strata --ignore-not-found -o name)
  if [[ -n $existing ]]; then
    cluster_token=$(kubectl -n mcp-system get secret strata -o jsonpath='{.data.CLUSTER_TOKEN}' | base64 -d || true)
    api_token=$(kubectl -n mcp-system get secret strata -o jsonpath='{.data.API_TOKEN}' | base64 -d || true)
  fi
  cluster_token=${cluster_token:-$(openssl rand -hex 32)}
  api_token=${api_token:-$(openssl rand -hex 32)}

  env_file=$(mktemp "$work_dir/strata.env.XXXXXX")
  printf 'CLUSTER_TOKEN=%s\nAPI_TOKEN=%s\n' "$cluster_token" "$api_token" > "$env_file"
  kubectl -n mcp-system create secret generic strata --from-env-file="$env_file" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  rm -f "$env_file"
  unset cluster_token api_token
}

mcp_strata_k8s_install() {
  local chart_dir mcp_dir="$DEPLOY_ROOT/kubernetes/mcp/strata"
  chart_dir=$(_strata_resolve_chart)

  log '安装 Strata MCP'
  kubectl create namespace mcp-system --dry-run=client -o yaml | kubectl apply -f -
  _strata_ensure_secret

  local -a flags=(
    --set-string "mode=${STRATA_MODE:-online}"
    --set-string "agent.hostPath=${STRATA_HOST_PATH:-/data/log}"
    --set-string existingSecret=strata
    --set-string fullnameOverride=strata
  )
  if [[ ${SINGLE_NODE:-false} == true ]]; then
    flags+=(--set server.replicaCount=1)
  elif [[ ${STRATA_INCLUDE_CONTROL_PLANE:-false} != true ]]; then
    flags+=(
      --set-json 'agent.tolerations=[]'
      --set-json 'agent.affinity={"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"node-role.kubernetes.io/control-plane","operator":"DoesNotExist"},{"key":"node-role.kubernetes.io/master","operator":"DoesNotExist"}]}]}}}'
    )
  fi
  if [[ -n ${STRATA_IMAGE_TAG:-} ]]; then
    flags+=(--set-string "image.tag=$STRATA_IMAGE_TAG")
  fi
  if [[ -n ${STRATA_VALUES_FILE:-} ]]; then
    flags+=(-f "$STRATA_VALUES_FILE")
  fi

  helm upgrade --install strata "$chart_dir" \
    --kube-context "$EXPECTED_CONTEXT" \
    --namespace mcp-system --create-namespace \
    "${flags[@]}" --wait --timeout 5m

  envsubst "\$MCP_GATEWAY_HOST" < "$mcp_dir/httproute.yaml" | kubectl apply -f -
  kubectl apply -f "$mcp_dir/networkpolicy.yaml"
  check_mcp_route strata-mcp
}

mcp_strata_k8s_upgrade() {
  local chart_dir
  chart_dir=$(_strata_resolve_chart)
  local -a flags=()
  if [[ -n ${STRATA_IMAGE_TAG:-} ]]; then
    flags+=(--set-string "image.tag=$STRATA_IMAGE_TAG")
  fi
  if [[ -n ${STRATA_VALUES_FILE:-} ]]; then
    flags+=(-f "$STRATA_VALUES_FILE")
  fi
  helm upgrade strata "$chart_dir" \
    --kube-context "$EXPECTED_CONTEXT" -n mcp-system \
    --reuse-values "${flags[@]}" --wait --timeout 5m
  check_mcp_route strata-mcp
}

mcp_strata_k8s_uninstall() {
  local crd
  log '卸载 Strata MCP'
  crd=$(kubectl get crd httproutes.gateway.networking.k8s.io --ignore-not-found -o name)
  if [[ -n $crd ]]; then
    kubectl -n mcp-system delete httproute strata-mcp --ignore-not-found
  fi
  kubectl -n mcp-system delete networkpolicy strata-mcp-gateway --ignore-not-found
  uninstall_release strata mcp-system
}
