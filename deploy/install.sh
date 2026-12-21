#!/usr/bin/env bash
# Unified Airlock deployment entrypoint across targets and optional MCP modules.
set -Eeuo pipefail
trap 'printf "%sAirlock 部署脚本失败（第 %s 行）。%s\n" "${C_RED:-}${C_BOLD:-}" "$LINENO" "${C_RESET:-}" >&2' ERR
umask 077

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

${C_BOLD}${C_CYAN}常用选项:${C_RESET}
  --driver <k8s|kubernetes|host>  部署驱动（默认 kubernetes，别名 k8s）
  --context <ctx>            Kubernetes context 名称
  --profile <ha|standalone>  部署形态（ha / standalone）
  --storage <builtin|external|sqlite>  存储模式
  --mcps <none|all|csv>      启用的 MCP 列表（如 k8s,grafana,strata 或 none）
  --image-repo <repo>        Airlock 镜像仓库（不含 tag）
  --image-tag <tag>          Airlock 镜像 tag
  --image-pull-policy <pol>  镜像拉取策略（如 Never / IfNotPresent / Always）
  --runner / --no-runner     是否启用 Airlock Runner
  --single-node              单节点集群适配（单副本 + 清空反亲和）
  -y, --yes                  非交互确认（跳过交互确认与默认值询问）
  -h, --help                 显示帮助
EOF
}

DRIVER=${DRIVER:-kubernetes}
AUTO_YES=${AUTO_YES:-false}
MCPS_SET=false
MCPS_ARG=""

_parse_args() {
  POSITIONAL=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -h|--help)
        usage
        exit 0
        ;;
      --driver)
        [[ $# -ge 2 ]] || die '--driver 需要参数'
        DRIVER=$2; shift 2 ;;
      --context)
        [[ $# -ge 2 ]] || die '--context 需要参数'
        EXPECTED_CONTEXT=$2; shift 2 ;;
      --profile)
        [[ $# -ge 2 ]] || die '--profile 需要参数'
        PROFILE=$2; shift 2 ;;
      --storage)
        [[ $# -ge 2 ]] || die '--storage 需要参数'
        STORAGE=$2; shift 2 ;;
      --mcps)
        [[ $# -ge 2 ]] || die '--mcps 需要参数'
        MCPS_SET=true; MCPS_ARG=$2; shift 2 ;;
      --image-repo)
        [[ $# -ge 2 ]] || die '--image-repo 需要参数'
        IMAGE_REPOSITORY=$2; shift 2 ;;
      --image-tag)
        [[ $# -ge 2 ]] || die '--image-tag 需要参数'
        IMAGE_TAG=$2; shift 2 ;;
      --image-pull-policy)
        [[ $# -ge 2 ]] || die '--image-pull-policy 需要参数'
        IMAGE_PULL_POLICY=$2; shift 2 ;;
      --runner)
        RUNNER_ENABLED=true; shift ;;
      --no-runner)
        RUNNER_ENABLED=false; shift ;;
      --single-node)
        SINGLE_NODE=true; shift ;;
      -y|--yes)
        AUTO_YES=true; shift ;;
      --)
        shift; POSITIONAL+=("$@"); break ;;
      -*)
        die "未知参数：$1（使用 --help 查看帮助）" ;;
      *)
        POSITIONAL+=("$1"); shift ;;
    esac
  done
}

main() {
  mcp_load_all
  _parse_args "$@"

  local cmd=install
  if [[ ${#POSITIONAL[@]} -gt 0 ]]; then
    case "${POSITIONAL[0]}" in
      install|upgrade|uninstall|add|remove|list-mcps|help)
        cmd=${POSITIONAL[0]}
        POSITIONAL=("${POSITIONAL[@]:1}")
        ;;
    esac
  fi

  case "$cmd" in
    help)
      usage
      return 0
      ;;
    list-mcps)
      mcp_list_available
      return 0
      ;;
  esac

  local norm_driver=${DRIVER,,}
  [[ $norm_driver == k8s ]] && norm_driver=kubernetes
  local driver_file="$DEPLOY_ROOT/$norm_driver/driver.sh"
  [[ -f $driver_file ]] || die "未知部署驱动：$DRIVER（可用：k8s, kubernetes, host）"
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
