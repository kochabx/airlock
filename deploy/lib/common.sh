#!/usr/bin/env bash
# Shared helpers for Airlock deployment scripts.

if [[ -z ${NO_COLOR:-} ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_RED=$'\033[31m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_BLUE=$'\033[34m'
  C_CYAN=$'\033[36m'
else
  C_RESET="" C_BOLD="" C_DIM="" C_RED="" C_GREEN="" C_YELLOW="" C_BLUE="" C_CYAN=""
fi

log()  { printf '%s==>%s %s%s%s\n' "${C_CYAN}${C_BOLD}" "${C_RESET}" "${C_BOLD}" "$*" "${C_RESET}"; }
ok()   { printf '%s✔%s %s\n' "${C_GREEN}${C_BOLD}" "${C_RESET}" "$*"; }
info() { printf '%sℹ%s %s\n' "${C_BLUE}" "${C_RESET}" "$*"; }
warn() { printf '%s警告:%s %s\n' "${C_YELLOW}${C_BOLD}" "${C_RESET}" "$*" >&2; }
die()  { printf '%s错误:%s %s\n' "${C_RED}${C_BOLD}" "${C_RESET}" "$*" >&2; exit 1; }

confirm_yes() {
  if [[ ${AUTO_YES:-false} == true ]]; then
    return 0
  fi
  local reply
  read -rp "$1 [y/N]: " reply
  [[ "$reply" =~ ^[Yy]([Ee][Ss])?$ ]]
}

require_tools() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null || die "缺少命令：$tool"
  done
}

select_context() {
  if [[ -z ${KUBECONFIG:-} && ! -r "${HOME:-/root}/.kube/config" && -r /etc/rancher/k3s/k3s.yaml ]]; then
    export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
    info "未设置 KUBECONFIG，已自动使用 $KUBECONFIG"
  fi
  local current_context requested=${1:-${EXPECTED_CONTEXT:-}}
  current_context=$(command kubectl config current-context 2>/dev/null) ||
    die 'kubeconfig 没有当前 context，请先执行 kubectl config use-context 并指定 NAME 列的值。'
  if [[ -z $requested ]]; then
    if [[ ${AUTO_YES:-false} == true ]]; then
      requested=$current_context
    else
      command kubectl config get-contexts
      read -rp "目标 Kubernetes context（NAME）[$current_context]，回车使用默认值: " requested
    fi
  fi
  EXPECTED_CONTEXT=${requested:-$current_context}
  if [[ "$EXPECTED_CONTEXT" != "$current_context" ]]; then
    die "输入的 context 是 \"$EXPECTED_CONTEXT\"，当前 context 是 \"$current_context\"。请使用 NAME 列的完整名称。"
  fi
  kubectl() { command kubectl --context "$EXPECTED_CONTEXT" "$@"; }
  export EXPECTED_CONTEXT
}

cluster_node_count() {
  kubectl get nodes --no-headers 2>/dev/null | wc -l | tr -d '[:space:]'
}

resolve_public_airlock_digest() {
  local token headers digest
  token=$(curl -fsS --connect-timeout 5 --max-time 15 \
    'https://ghcr.io/token?service=ghcr.io&scope=repository:kochabx/airlock:pull' |
    jq -er '.token | strings | select(length > 0)') || return 1
  headers=$(curl -fsSI --connect-timeout 5 --max-time 15 \
    -H "Authorization: Bearer $token" \
    -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
    'https://ghcr.io/v2/kochabx/airlock/manifests/latest') || return 1
  digest=$(awk 'tolower($1) == "docker-content-digest:" { sub(/\r$/, "", $2); print $2 }' <<< "$headers")
  [[ $digest =~ ^sha256:[a-f0-9]{64}$ ]] || return 1
  printf '%s\n' "$digest"
}

# Populate caller's AIRLOCK_IMAGE_FLAGS array.
# Respects pre-set IMAGE_REPOSITORY, IMAGE_TAG, IMAGE_DIGEST, IMAGE_PULL_POLICY.
read_airlock_image() {
  local default_repo=${1:-ghcr.io/kochabx/airlock}
  local image_repository=${IMAGE_REPOSITORY:-}
  local image_tag=${IMAGE_TAG:-}
  local image_digest=${IMAGE_DIGEST:-}

  if [[ -z $image_repository ]]; then
    if [[ ${AUTO_YES:-false} == true ]]; then
      image_repository=$default_repo
    else
      read -rp "Airlock 镜像仓库（不含 tag）[$default_repo]: " image_repository
      image_repository=${image_repository:-$default_repo}
    fi
  fi
  [[ $image_repository =~ ^[a-zA-Z0-9][a-zA-Z0-9./_:-]*$ && ${image_repository##*/} != *:* ]] ||
    die '镜像仓库格式无效，请填写不含 tag 的仓库路径。'

  AIRLOCK_IMAGE_FLAGS=()
  if [[ -n $image_digest ]]; then
    [[ $image_digest =~ ^sha256:[a-f0-9]{64}$ ]] || die '镜像 digest 格式无效。'
    AIRLOCK_IMAGE_FLAGS=(--set-string "image.digest=$image_digest")
  elif [[ -n $image_tag ]]; then
    [[ $image_tag =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$ ]] || die '请输入有效的镜像 tag。'
    AIRLOCK_IMAGE_FLAGS=(--set-string "image.tag=$image_tag" --set-string image.digest=)
  elif [[ $image_repository == "$default_repo" ]]; then
    if [[ ${AUTO_YES:-false} != true ]]; then
      read -rp 'Airlock 镜像 tag [回车查找 latest 并锁定 digest]: ' image_tag
    fi
    if [[ -z $image_tag ]]; then
      require_tools curl jq
      local digest
      digest=$(resolve_public_airlock_digest) ||
        die '无法解析公开镜像的 latest。请检查包可见性、发布状态和网络，或设置 IMAGE_TAG 环境变量后重跑。'
      AIRLOCK_IMAGE_FLAGS=(--set-string "image.digest=$digest")
      info "使用镜像 ${image_repository}@${digest}（latest）"
    else
      [[ $image_tag =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$ ]] || die '请输入有效的镜像 tag。'
      AIRLOCK_IMAGE_FLAGS=(--set-string "image.tag=$image_tag" --set-string image.digest=)
    fi
  else
    read -rp 'Airlock 镜像 tag: ' image_tag
    [[ $image_tag =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$ ]] || die '请输入有效的镜像 tag。'
    AIRLOCK_IMAGE_FLAGS=(--set-string "image.tag=$image_tag" --set-string image.digest=)
  fi

  AIRLOCK_IMAGE_FLAGS+=(--set-string "image.repository=$image_repository")
  if [[ -n ${IMAGE_PULL_POLICY:-} ]]; then
    AIRLOCK_IMAGE_FLAGS+=(--set-string "image.pullPolicy=$IMAGE_PULL_POLICY")
  fi
}
