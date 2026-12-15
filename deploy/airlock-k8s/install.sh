#!/usr/bin/env bash
# Install or uninstall Airlock and its MCP dependencies from the repository root.
set -euo pipefail
umask 077

mcp_dir=deploy/airlock-k8s/mcp-servers
examples=examples/kubernetes

usage() {
  cat <<'EOF'
用法: deploy/airlock-k8s/install.sh [install|uninstall]

命令:
  install    安装 Airlock 及其 MCP 依赖（默认）
  uninstall  卸载所有已安装的 Airlock、MCP 依赖、数据、凭据与本地证书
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

install_all() {
  [[ -x "$mcp_dir/install.sh" && -f charts/Chart.yaml ]] || {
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
  test -n "$image_tag"
  read -rp 'Agent 和运维共用的命名空间 [airlock]: ' access_namespace
  access_namespace=${access_namespace:-airlock}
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
    test -s "$database_ca"
    read -rp 'Redis TLS 地址（主机名:端口）: ' redis_address
    [[ "$redis_address" =~ ^[A-Za-z0-9.-]+:[0-9]+$ ]]
    read -rsp 'PostgreSQL 完整 DSN（sslmode=verify-full，sslrootcert=/etc/airlock-trust/ca.crt）: ' postgres_dsn
    printf '\n'
    read -rsp 'Redis 密码: ' redis_password
    printf '\n'
    if [[ "$postgres_dsn" != *sslmode=verify-full* ||
          "$postgres_dsn" != *sslrootcert=/etc/airlock-trust/ca.crt* ]]; then
      echo 'PostgreSQL DSN 需配置 sslmode=verify-full 和 sslrootcert=/etc/airlock-trust/ca.crt。' >&2
      exit 1
    fi
    test -n "$redis_password"
    if ! cmp -s "$database_ca" "$CERT_DIR/database-ca.crt"; then
      { printf '\n'; cat "$database_ca"; } >> "$CERT_DIR/ca.crt"
      install -m 600 "$database_ca" "$CERT_DIR/database-ca.crt"
    fi
    sed "s|redis.airlock-data.svc.cluster.local:6379|$redis_address|" \
      "$examples/airlock.yaml" > "$work_dir/airlock.yaml"
    storage_flags+=(--set-file "config.airlock\.yaml=$work_dir/airlock.yaml")
  fi

  local pull_secret
  pull_flags=()
  read -rp '镜像拉取 Secret（airlock 命名空间，公开镜像留空）: ' pull_secret
  if [[ -n "$pull_secret" ]]; then
    kubectl -n airlock get secret "$pull_secret" -o name
    pull_flags=(--set-string "imagePullSecrets[0].name=$pull_secret")
  fi

  "$mcp_dir/install.sh"
  if [[ "$storage_mode" == builtin ]]; then
    "$mcp_dir/gateway/certs.sh" data
  fi
  kubectl create namespace airlock --dry-run=client -o yaml | kubectl apply -f -

  local existing_runtime key grafana_token
  existing_runtime=$(kubectl -n airlock get secret airlock-runtime --ignore-not-found -o name)
  if [[ -n "$existing_runtime" ]]; then
    key=$(kubectl -n airlock get secret airlock-runtime -o jsonpath='{.data.AIRLOCK_SECRET_KEY}' | base64 -d)
    test -n "$key"
  else
    key=$(openssl rand -hex 32)
  fi
  grafana_token=$(kubectl -n mcp-system get secret grafana-mcp -o jsonpath='{.data.server-token}' | base64 -d)
  test -n "$grafana_token"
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
    --set-string image.repository="$image_repository" --set-string image.tag="$image_tag" \
    --set-string "networkPolicy.ingressNamespaces[0]=$access_namespace" \
    --set-string "networkPolicy.adminNamespaces[0]=$access_namespace" \
    --set-file "config.upstreams\.yaml=$work_dir/upstreams.yaml" \
    --set-file "config.exports\.yaml=$examples/exports.yaml"

  # Restart an existing release even if only runtime Secret contents changed.
  if [[ -n "$existing_airlock" ]]; then
    kubectl -n airlock rollout restart deployment/airlock
  fi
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

  local cert_dir="${CERT_DIR:-/etc/airlock/certs}"
  if ! confirm_yes "确认从集群 $EXPECTED_CONTEXT 卸载所有已安装的 Airlock、MCP 依赖、数据、凭据及本地证书（$cert_dir）？"; then
    echo '已取消卸载。'
    return 0
  fi

  echo '卸载 Airlock'
  if helm status airlock --kube-context "$EXPECTED_CONTEXT" -n airlock >/dev/null 2>&1; then
    helm uninstall airlock --kube-context "$EXPECTED_CONTEXT" -n airlock --wait --timeout 5m
  fi
  kubectl -n airlock delete secret \
    airlock-mcp-client airlock-trust airlock-postgresql-tls airlock-redis-tls \
    airlock-runtime airlock-postgresql --ignore-not-found
  kubectl -n airlock delete pvc -l app.kubernetes.io/instance=airlock --ignore-not-found
  kubectl -n airlock delete pvc data-airlock-postgresql-0 --ignore-not-found
  delete_namespace_if_empty airlock

  SKIP_CONFIRM=1 "$mcp_dir/install.sh" uninstall

  if [[ -n "$cert_dir" && "$cert_dir" != "/" && -d "$cert_dir" ]]; then
    rm -rf "$cert_dir"
    printf '已删除本地证书目录：%s\n' "$cert_dir"
  fi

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
