#!/usr/bin/env bash
# Install or uninstall Airlock and its MCP dependencies from the repository root.
set -Eeuo pipefail
trap 'printf "Airlock 部署脚本失败（第 %s 行）。\n" "$LINENO" >&2' ERR
umask 077

mcp_dir=deploy/airlock-k8s/mcp-servers
certs=deploy/airlock-k8s/pki/certs.sh
examples=examples/kubernetes

usage() {
  cat <<'EOF'
用法: deploy/airlock-k8s/install.sh [install|uninstall]

命令:
  install    安装 Airlock、Airlock Runner 及其 MCP 依赖（默认）
  uninstall  卸载 Airlock、Runner 和 MCP 组件（保留命名空间、数据库数据和本地证书）
EOF
}

die() { printf '%s\n' "$*" >&2; exit 1; }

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
  command kubectl config get-contexts
  read -rp "目标 Kubernetes context（NAME）[$current_context]，回车使用默认值: " EXPECTED_CONTEXT
  EXPECTED_CONTEXT=${EXPECTED_CONTEXT:-$current_context}
  if [[ "$EXPECTED_CONTEXT" != "$current_context" ]]; then
    printf '输入的 context 是 "%s"，当前 context 是 "%s"。请使用 NAME 列的完整名称。\n' "$EXPECTED_CONTEXT" "$current_context" >&2
    exit 1
  fi
  kubectl() { command kubectl --context "$EXPECTED_CONTEXT" "$@"; }
  export EXPECTED_CONTEXT
}

install_all() {
  [[ -x "$mcp_dir/install.sh" && -x "$certs" && -f charts/Chart.yaml ]] || {
    echo '请从仓库根目录运行。' >&2
    exit 1
  }
  require_tools kubectl helm openssl envsubst base64
  select_context
  kubectl get nodes

  local image_repository image_tag access_namespace storage_mode
  local -a storage_flags pull_flags
  read -rp 'Airlock 镜像仓库（不含 tag）[ghcr.io/kochabx/airlock]: ' image_repository
  image_repository=${image_repository:-ghcr.io/kochabx/airlock}
  read -rp 'Airlock 固定镜像 tag: ' image_tag
  [[ $image_tag =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$ ]] || die '请输入有效的镜像 tag。'
  [[ $image_repository =~ ^[a-zA-Z0-9][a-zA-Z0-9./_:-]*$ && ${image_repository##*/} != *:* ]] ||
    die '镜像仓库格式无效，请填写不含 tag 的仓库路径。'
  read -rp 'Agent 命名空间 [airlock]: ' access_namespace
  access_namespace=${access_namespace:-airlock}
  [[ ${#access_namespace} -le 63 && $access_namespace =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]] ||
    die 'Agent 命名空间格式无效。'
  if [[ "$access_namespace" != airlock ]]; then
    kubectl get namespace "$access_namespace"
  fi

  read -rp '存储模式 external（生产） / builtin [external]: ' storage_mode
  storage_mode=${storage_mode:-external}
  case "$storage_mode" in
    external) storage_flags=(--set postgresql.enabled=false --set redis.enabled=false) ;;
    builtin) storage_flags=(--set postgresql.enabled=true --set redis.enabled=true) ;;
    *) echo '存储模式请输入 external 或 builtin。' >&2; exit 1 ;;
  esac

  # Do not accidentally switch the backing store of an existing installation.
  local existing_airlock existing_db
  existing_airlock=$(kubectl -n airlock get configmap airlock-config --ignore-not-found -o name)
  if [[ -n "$existing_airlock" ]]; then
    existing_db=$(kubectl -n airlock get sts airlock-postgresql --ignore-not-found -o name)
    if [[ ( "$storage_mode" == builtin && -z "$existing_db" ) ||
          ( "$storage_mode" == external && -n "$existing_db" ) ]]; then
      echo '现有安装使用不同的存储模式，请先完成数据库迁移。' >&2
      exit 1
    fi
  fi

  export AIRLOCK_NAMESPACE=airlock AIRLOCK_RELEASE=airlock AIRLOCK_CONTEXT="$EXPECTED_CONTEXT" CLUSTER_DOMAIN=cluster.local
  export CERT_DIR="${CERT_DIR:-/etc/airlock/certs}"
  export MCP_GATEWAY_HOST="${MCP_GATEWAY_HOST:-mcp.mcp-gateway.svc.cluster.local}"
  [[ "$MCP_GATEWAY_HOST" =~ ^[a-z0-9][a-z0-9.-]*[a-z0-9]$ ]] || {
    echo 'MCP_GATEWAY_HOST 必须是证书使用的 DNS 名称，不能带端口。' >&2
    exit 1
  }
  install -d -m 700 "$CERT_DIR"
  work_dir=$(mktemp -d)
  trap 'rm -rf "${work_dir:-}"' EXIT

  local database_ca redis_address postgres_dsn redis_password
  if [[ "$storage_mode" == external ]]; then
    read -rp '数据库 PEM 信任包路径: ' database_ca
    read -rp 'Redis TLS 地址（主机名:端口）: ' redis_address
    if [[ ! $redis_address =~ ^[A-Za-z0-9.-]+:[0-9]{1,5}$ ]] ||
      ((10#${redis_address##*:} < 1 || 10#${redis_address##*:} > 65535)); then
      die 'Redis TLS 地址需使用主机名和 1–65535 范围内的端口。'
    fi
    read -rsp 'PostgreSQL 完整 DSN（sslmode=verify-full，sslrootcert=/etc/airlock-trust/ca.crt）: ' postgres_dsn
    printf '\n'
    read -rsp 'Redis 密码: ' redis_password
    printf '\n'
    if [[ "$postgres_dsn" != *sslmode=verify-full* ||
          "$postgres_dsn" != *sslrootcert=/etc/airlock-trust/ca.crt* ]]; then
      echo 'PostgreSQL DSN 需配置 sslmode=verify-full 和 sslrootcert=/etc/airlock-trust/ca.crt。' >&2
      exit 1
    fi
    [[ -n $redis_password ]] || die 'Redis 密码不能为空。'
    "$certs" database-ca "$database_ca"
    sed "s|redis.airlock-data.svc.cluster.local:6379|$redis_address|" \
      "$examples/airlock.yaml" > "$work_dir/airlock.yaml"
    storage_flags+=(--set-file "config.airlock\.yaml=$work_dir/airlock.yaml")
  fi

  local pull_secret
  pull_flags=()
  read -rp '镜像拉取 Secret（airlock 命名空间，公开镜像留空）: ' pull_secret
  if [[ -n "$pull_secret" ]]; then
    [[ $pull_secret =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || die '镜像拉取 Secret 名称格式无效。'
    kubectl -n airlock get secret "$pull_secret" -o name
    pull_flags=(--set-string "imagePullSecrets[0].name=$pull_secret")
  fi

  "$mcp_dir/install.sh"
  if [[ "$storage_mode" == builtin ]]; then
    "$certs" data
  fi
  kubectl create namespace airlock --dry-run=client -o yaml | kubectl apply -f -

  local existing_runtime key grafana_token
  existing_runtime=$(kubectl -n airlock get secret airlock-runtime --ignore-not-found -o name)
  if [[ -n "$existing_runtime" ]]; then
    key=$(kubectl -n airlock get secret airlock-runtime -o jsonpath='{.data.AIRLOCK_SECRET_KEY}' | base64 -d)
    [[ -n $key ]] || die '现有 airlock-runtime 缺少 AIRLOCK_SECRET_KEY，请恢复原密钥后重试。'
  else
    key=$(openssl rand -hex 32)
  fi
  grafana_token=$(kubectl -n mcp-system get secret grafana-mcp -o jsonpath='{.data.server-token}' | base64 -d)
  [[ -n $grafana_token ]] || die 'grafana-mcp Secret 缺少 server-token。'
  printf 'AIRLOCK_SECRET_KEY=%s\nGRAFANA_MCP_TOKEN=%s\n' "$key" "$grafana_token" > "$work_dir/runtime.env"
  if [[ "$storage_mode" == external ]]; then
    printf 'AIRLOCK_PLANS_DSN=%s\nAIRLOCK_REDIS_PASSWORD=%s\n' "$postgres_dsn" "$redis_password" >> "$work_dir/runtime.env"
  fi
  unset key grafana_token postgres_dsn redis_password

  kubectl -n airlock create secret generic airlock-runtime --from-env-file="$work_dir/runtime.env" \
    --dry-run=client -o yaml | kubectl apply --server-side --field-manager=airlock-deploy -f -
  rm -f "$work_dir/runtime.env"

  sed "s|mcp.internal.example|$MCP_GATEWAY_HOST|g" "$examples/upstreams.yaml" > "$work_dir/upstreams.yaml"
  helm upgrade --install airlock ./charts --kube-context "$EXPECTED_CONTEXT" -n airlock \
    -f "$examples/helm/airlock-values.yaml" "${storage_flags[@]}" "${pull_flags[@]}" \
    --set runner.enabled=true --set-string image.repository="$image_repository" --set-string image.tag="$image_tag" \
    --set-string "networkPolicy.ingressNamespaces[0]=$access_namespace" \
    --set-string "networkPolicy.adminNamespaces[0]=$access_namespace" \
    --set-file "config.upstreams\.yaml=$work_dir/upstreams.yaml" \
    --set-file "config.exports\.yaml=$examples/exports.yaml"

  # Restart an existing release even if only runtime Secret contents changed.
  if [[ -n "$existing_airlock" ]]; then
    kubectl -n airlock rollout restart deployment/airlock
  fi
  kubectl -n airlock rollout status deployment/airlock-runner --timeout=10m
  kubectl -n airlock rollout status deployment/airlock --timeout=10m
  kubectl -n airlock exec deployment/airlock -- airlock check -c /etc/airlock/airlock.yaml
  printf '\n部署通过检查。首次登录按 deploy/airlock-k8s/README.md 的初始化步骤创建管理员、绑定 TOTP 和审核工具。\n'
}

uninstall_all() {
  [[ -x "$mcp_dir/install.sh" && -f charts/Chart.yaml ]] || {
    echo '请从仓库根目录运行。' >&2
    exit 1
  }
  require_tools kubectl helm
  select_context

  if ! confirm_yes "确认从集群 $EXPECTED_CONTEXT 卸载 Airlock、Runner 和 MCP 组件？"; then
    echo '已取消卸载。'
    return 0
  fi

  echo '卸载 Airlock'
  local release
  release=$(helm list --all --short --filter '^airlock$' --kube-context "$EXPECTED_CONTEXT" -n airlock)
  if [[ -n $release ]]; then
    helm uninstall airlock --kube-context "$EXPECTED_CONTEXT" -n airlock --wait --timeout 5m
  fi
  kubectl -n airlock delete secret \
    airlock-mcp-client airlock-trust airlock-postgresql-tls airlock-redis-tls --ignore-not-found
  SKIP_CONFIRM=1 "$mcp_dir/install.sh" uninstall

  printf '\n卸载完成。\n'
}

main() {
  local cmd=${1:-install}
  if [[ $# -gt 1 ]]; then
    usage >&2
    exit 1
  fi
  case "$cmd" in
    install) install_all ;;
    uninstall) uninstall_all ;;
    -h|--help|help) usage ;;
    *) usage >&2; exit 1 ;;
  esac
}

main "$@"
