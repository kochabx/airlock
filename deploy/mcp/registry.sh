#!/usr/bin/env bash
# Auto-discovery and dispatch registry for deploy/mcp/*/module.sh.

MCP_ROOT=${MCP_ROOT:-$DEPLOY_ROOT/mcp}
declare -ga MCP_REGISTERED=()

mcp_normalize_name() {
  case "${1,,}" in
    k8s|k8s-mcp|kubernetes|kubernetes-mcp) printf 'kubernetes\n' ;;
    grafana|grafana-mcp) printf 'grafana\n' ;;
    strata|strata-mcp) printf 'strata\n' ;;
    *) printf '%s\n' "${1,,}" ;;
  esac
}

mcp_load_all() {
  MCP_REGISTERED=()
  local ordered=(kubernetes grafana strata)
  local name mod
  for name in "${ordered[@]}"; do
    mod="$MCP_ROOT/$name/module.sh"
    if [[ -f $mod ]]; then
      # shellcheck source=/dev/null
      source "$mod"
      MCP_REGISTERED+=("$name")
    fi
  done
  for mod in "$MCP_ROOT"/*/module.sh; do
    [[ -f $mod ]] || continue
    name=$(basename "$(dirname "$mod")")
    if ! mcp_is_registered "$name"; then
      # shellcheck source=/dev/null
      source "$mod"
      MCP_REGISTERED+=("$name")
    fi
  done
}

mcp_is_registered() {
  local target=$1 item
  for item in "${MCP_REGISTERED[@]}"; do
    [[ $item == "$target" ]] && return 0
  done
  return 1
}

mcp_fn_name() {
  local name=${1//-/_} hook=$2
  printf 'mcp_%s_%s\n' "$name" "$hook"
}

mcp_has_hook() {
  local fn
  fn=$(mcp_fn_name "$1" "$2")
  declare -F "$fn" >/dev/null 2>&1
}

mcp_call() {
  local name=$1 hook=$2
  shift 2
  local fn
  fn=$(mcp_fn_name "$name" "$hook")
  declare -F "$fn" >/dev/null 2>&1 || return 127
  "$fn" "$@"
}

mcp_list_available() {
  local name
  for name in "${MCP_REGISTERED[@]}"; do
    mcp_call "$name" meta
  done
}

# Parse comma-separated MCP list into caller's SELECTED_MCPS array.
# Supports "none" and "all".
mcp_parse_csv() {
  local raw=$1
  SELECTED_MCPS=()
  raw=${raw//[[:space:]]/}
  [[ -z $raw || ${raw,,} == none ]] && return 0
  if [[ ${raw,,} == all ]]; then
    SELECTED_MCPS=("${MCP_REGISTERED[@]}")
    return 0
  fi
  local -a parts=()
  local item norm existing dup
  IFS=',' read -ra parts <<< "$raw"
  for item in "${parts[@]}"; do
    [[ -n $item ]] || continue
    norm=$(mcp_normalize_name "$item")
    mcp_is_registered "$norm" || die "未知的 MCP 模块：$item（可用：${MCP_REGISTERED[*]}）"
    dup=false
    for existing in "${SELECTED_MCPS[@]}"; do
      [[ $existing == "$norm" ]] && { dup=true; break; }
    done
    [[ $dup == false ]] && SELECTED_MCPS+=("$norm")
  done
}
