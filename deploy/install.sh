#!/usr/bin/env bash
# Unified Airlock deployment entrypoint across targets and optional MCP modules.
if (( BASH_VERSINFO[0] < 4 )); then
  printf '错误: 需要 Bash 4.0 及以上版本（macOS 请通过 brew install bash 安装）。\n' >&2
  exit 1
fi

set -Eeuo pipefail
umask 077

_on_err() {
  local rc=$?
  local src=${BASH_SOURCE[1]:-${BASH_SOURCE[0]}}
  local line=${BASH_LINENO[0]:-$LINENO}
  local fn=${FUNCNAME[1]:-main}
  printf '%sAirlock 部署脚本失败（%s:%s in %s, exit %s）。%s\n' \
    "${C_RED:-}${C_BOLD:-}" "$src" "$line" "$fn" "$rc" "${C_RESET:-}" >&2
}
trap '_on_err' ERR

DEPLOY_ROOT=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
REPO_ROOT=$(CDPATH='' cd -- "$DEPLOY_ROOT/.." && pwd -P)
export DEPLOY_ROOT REPO_ROOT

# shellcheck source=/dev/null
source "$DEPLOY_ROOT/lib/common.sh"
# shellcheck source=/dev/null
source "$DEPLOY_ROOT/lib/seed.sh"
# shellcheck source=/dev/null
source "$DEPLOY_ROOT/mcp/registry.sh"

usage() {
  cat <<EOF
${C_BOLD}${C_CYAN}用法:${C_RESET} deploy/install.sh [install|uninstall|list-mcps] [选项]
      deploy/install.sh upgrade [all|airlock|gateway|mcp|<mcp名>] [选项]
      deploy/install.sh add <mcp名...> [选项]
      deploy/install.sh remove <mcp名...> [选项]

${C_BOLD}${C_CYAN}命令:${C_RESET}
  ${C_GREEN}install${C_RESET}            安装 Airlock（及所选 MCP 模块，默认）
  ${C_GREEN}upgrade${C_RESET}            升级已安装组件，默认 all
  ${C_GREEN}uninstall${C_RESET}          卸载全部组件、命名空间及本地证书
  ${C_GREEN}add${C_RESET}                向现有安装追加启用 MCP 模块
  ${C_GREEN}remove${C_RESET}             从现有安装移除 MCP 模块
  ${C_GREEN}list-mcps${C_RESET}          列出所有可用的 MCP 模块

${C_BOLD}${C_CYAN}通用选项:${C_RESET}
  --driver <k8s|kubernetes|host>  部署驱动（默认 kubernetes，别名 k8s）
  --context <ctx>            Kubernetes context 名称
  -y, --yes                  非交互确认（跳过交互确认与默认值询问）
  -h, --help                 显示帮助

${C_BOLD}${C_CYAN}安装选项（仅 install）:${C_RESET}
  --profile <ha|standalone>  部署形态（ha / standalone）
  --storage <builtin|external>  存储模式（仅 ha 模式有效，standalone 自动使用 SQLite）
  --mcps <none|all|csv>      启用的 MCP 列表（如 k8s,grafana,strata 或 none）
  --runner / --no-runner     是否启用 Airlock Runner
  --single-node              单节点集群适配（单副本 + 清空反亲和，单节点集群自动启用）

${C_BOLD}${C_CYAN}常用环境变量:${C_RESET}
  AIRLOCK_NAMESPACE          部署命名空间（默认 airlock）
  AIRLOCK_RELEASE            Helm release 名称（默认 airlock）
  CERT_DIR                   本地证书目录（默认 /etc/airlock/certs）
  MCP_GATEWAY_HOST           MCP Gateway DNS 名称（默认 mcp.mcp-gateway.svc.cluster.local）
  NO_COLOR                   设为非空值时禁用彩色输出
EOF
}

export DRIVER=${DRIVER:-kubernetes}
export AUTO_YES=${AUTO_YES:-false}
export MCPS_SET=false
export MCPS_ARG=""
export EXPECTED_CONTEXT=${EXPECTED_CONTEXT:-}
export PROFILE=${PROFILE:-}
export STORAGE=${STORAGE:-}
export RUNNER_ENABLED=${RUNNER_ENABLED:-}
export SINGLE_NODE=${SINGLE_NODE:-}

_require_arg() {
  local opt=$1
  shift
  [[ $# -ge 1 && -n $1 && $1 != -* ]] || die "$opt 需要参数"
}

_parse_args() {
  POSITIONAL=()
  INSTALL_ONLY_OPTS=()
  while [[ $# -gt 0 ]]; do
    if [[ $1 == -- ]]; then
      shift
      POSITIONAL+=("$@")
      break
    fi
    if [[ $1 == --*=* ]]; then
      local opt=${1%%=*} val=${1#*=}
      case "$opt" in
        --driver|--context|--profile|--storage|--mcps)
          shift
          set -- "$opt" "$val" "$@"
          ;;
        --runner|--no-runner|--single-node|--yes|--help)
          die "$opt 不接受参数值"
          ;;
      esac
    fi
    case "$1" in
      -h|--help)
        usage
        exit 0
        ;;
      --driver)
        _require_arg "$1" "${@:2}"
        DRIVER=$2; shift 2 ;;
      --context)
        _require_arg "$1" "${@:2}"
        EXPECTED_CONTEXT=$2; shift 2 ;;
      --profile)
        _require_arg "$1" "${@:2}"
        PROFILE=$2; INSTALL_ONLY_OPTS+=("$1"); shift 2 ;;
      --storage)
        _require_arg "$1" "${@:2}"
        STORAGE=$2; INSTALL_ONLY_OPTS+=("$1"); shift 2 ;;
      --mcps)
        _require_arg "$1" "${@:2}"
        MCPS_SET=true; MCPS_ARG=$2; INSTALL_ONLY_OPTS+=("$1"); shift 2 ;;
      --runner)
        RUNNER_ENABLED=true; INSTALL_ONLY_OPTS+=("$1"); shift ;;
      --no-runner)
        RUNNER_ENABLED=false; INSTALL_ONLY_OPTS+=("$1"); shift ;;
      --single-node)
        SINGLE_NODE=true; INSTALL_ONLY_OPTS+=("$1"); shift ;;
      -y|--yes)
        AUTO_YES=true; shift ;;
      -*)
        die "未知参数：$1（使用 --help 查看帮助）" ;;
      *)
        POSITIONAL+=("$1"); shift ;;
    esac
  done
}

main() {
  _parse_args "$@"

  local cmd=install
  if [[ ${#POSITIONAL[@]} -gt 0 ]]; then
    case "${POSITIONAL[0]}" in
      install|upgrade|uninstall|add|remove|list-mcps|help)
        cmd=${POSITIONAL[0]}
        POSITIONAL=("${POSITIONAL[@]:1}")
        ;;
      *)
        die "未知命令：${POSITIONAL[0]}（可用：install, upgrade, uninstall, add, remove, list-mcps, help）"
        ;;
    esac
  fi

  if [[ $cmd == help ]]; then
    usage
    return 0
  fi

  if [[ $cmd != install && ${#INSTALL_ONLY_OPTS[@]} -gt 0 ]]; then
    die "$cmd 不支持以下仅限 install 的选项：${INSTALL_ONLY_OPTS[*]}"
  fi

  mcp_load_all
  if [[ $cmd == list-mcps ]]; then
    [[ ${#POSITIONAL[@]} -eq 0 ]] || die "list-mcps 不接受额外位置参数：${POSITIONAL[*]}"
    mcp_list_available
    return 0
  fi

  local norm_driver
  case "${DRIVER,,}" in
    k8s|kubernetes) norm_driver=kubernetes ;;
    host) norm_driver=host ;;
    *) die "未知部署驱动：$DRIVER（可用：k8s, kubernetes, host）" ;;
  esac
  local driver_file="$DEPLOY_ROOT/$norm_driver/driver.sh"
  [[ -f $driver_file ]] || die "部署驱动文件缺失：$driver_file"
  # shellcheck source=/dev/null
  source "$driver_file"

  case "$cmd" in
    install)
      [[ ${#POSITIONAL[@]} -eq 0 ]] || die "install 不接受额外位置参数：${POSITIONAL[*]}"
      driver_install
      ;;
    upgrade)
      [[ ${#POSITIONAL[@]} -le 1 ]] || die 'upgrade 最多接受一个目标参数'
      driver_upgrade "${POSITIONAL[0]:-all}"
      ;;
    uninstall)
      [[ ${#POSITIONAL[@]} -eq 0 ]] || die "uninstall 不接受额外位置参数：${POSITIONAL[*]}"
      driver_uninstall
      ;;
    add)
      driver_add_mcp "${POSITIONAL[@]}"
      ;;
    remove)
      driver_remove_mcp "${POSITIONAL[@]}"
      ;;
  esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
