#!/usr/bin/env bash
# Install or uninstall Airlock and its MCP dependencies.
set -Eeuo pipefail
trap 'printf "Airlock 部署脚本失败（第 %s 行）。\n" "$LINENO" >&2' ERR
umask 077

deploy_dir=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_dir=$(CDPATH='' cd -- "$deploy_dir/../.." && pwd -P)
mcp_dir=$deploy_dir/mcp
certs=$deploy_dir/pki/certs.sh
examples=$repo_dir/examples/kubernetes
chart=$repo_dir/charts

usage() {
  cat <<'EOF'
用法: deploy/kubernetes/install.sh [install|uninstall|mcp-install|mcp-uninstall]

命令:
  install        安装 Airlock、Airlock Runner 及其 MCP 依赖（默认）
  uninstall      卸载 Airlock、Runner 和 MCP 组件（保留命名空间、数据库数据和本地证书）
  mcp-install    仅安装 MCP Gateway 和 MCP Servers
  mcp-uninstall  仅卸载 MCP Gateway 和 MCP Servers（保留命名空间和 CRD）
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
  local current_context requested=${1:-}
  current_context=$(command kubectl config current-context 2>/dev/null) || {
    echo 'kubeconfig 没有当前 context，请先执行 kubectl config use-context 并指定 NAME 列的值。' >&2
    exit 1
  }
  if [[ -z $requested ]]; then
    command kubectl config get-contexts
    read -rp "目标 Kubernetes context（NAME）[$current_context]，回车使用默认值: " requested
  fi
  EXPECTED_CONTEXT=${requested:-$current_context}
  if [[ "$EXPECTED_CONTEXT" != "$current_context" ]]; then
    printf '输入的 context 是 "%s"，当前 context 是 "%s"。请使用 NAME 列的完整名称。\n' "$EXPECTED_CONTEXT" "$current_context" >&2
    exit 1
  fi
  kubectl() { command kubectl --context "$EXPECTED_CONTEXT" "$@"; }
  export EXPECTED_CONTEXT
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

install_all() {
  [[ -d "$mcp_dir" && -x "$certs" && -f "$chart/Chart.yaml" ]] || {
    echo '找不到部署脚本或 Helm Chart，请使用完整的仓库检出。' >&2
    exit 1
  }
  require_tools kubectl helm openssl envsubst base64
  select_context
  kubectl get nodes

  local image_repository image_tag access_namespace storage_mode
  local -a storage_flags pull_flags image_flags
  read -rp 'Airlock 镜像仓库（不含 tag）[ghcr.io/kochabx/airlock]: ' image_repository
  image_repository=${image_repository:-ghcr.io/kochabx/airlock}
  [[ $image_repository =~ ^[a-zA-Z0-9][a-zA-Z0-9./_:-]*$ && ${image_repository##*/} != *:* ]] ||
    die '镜像仓库格式无效，请填写不含 tag 的仓库路径。'
  if [[ $image_repository == ghcr.io/kochabx/airlock ]]; then
    read -rp 'Airlock 镜像 tag [回车查找 latest 并锁定 digest]: ' image_tag
    if [[ -z $image_tag ]]; then
      require_tools curl jq
      local digest
      digest=$(resolve_public_airlock_digest) ||
        die '无法解析公开镜像的 latest。请检查包可见性、发布状态和网络，或重跑并指定已有的镜像 tag。'
      image_flags=(--set-string "image.digest=$digest")
      printf '使用镜像 %s@%s（latest）\n' "$image_repository" "$digest"
    fi
  else
    read -rp 'Airlock 镜像 tag: ' image_tag
  fi
  if [[ -n $image_tag || $image_repository != ghcr.io/kochabx/airlock ]]; then
    [[ $image_tag =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$ ]] || die '请输入有效的镜像 tag。'
    image_flags=(--set-string "image.tag=$image_tag")
  fi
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

  install_mcp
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
  helm upgrade --install airlock "$chart" --kube-context "$EXPECTED_CONTEXT" -n airlock \
    -f "$examples/helm/airlock-values.yaml" "${storage_flags[@]}" "${pull_flags[@]}" \
    --set runner.enabled=true --set-string image.repository="$image_repository" "${image_flags[@]}" \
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
  printf '\n部署通过检查。首次登录按 deploy/kubernetes/README.md 的初始化步骤创建管理员、绑定 TOTP 和审核工具。\n'
}

uninstall_all() {
  require_tools kubectl helm
  select_context

  if ! confirm_yes "确认从集群 $EXPECTED_CONTEXT 卸载 Airlock、Runner 和 MCP 组件？"; then
    echo '已取消卸载。'
    return 0
  fi

  echo '卸载 Airlock'
  uninstall_release airlock airlock
  kubectl -n airlock delete secret \
    airlock-mcp-client airlock-trust airlock-postgresql-tls airlock-redis-tls --ignore-not-found
  uninstall_mcp

  printf '\n卸载完成。\n'
}

install_mcp() (
  [[ -x "$certs" ]] || die "找不到证书脚本：$certs"
  export CERT_DIR="${CERT_DIR:-$repo_dir/.local/mcp/$EXPECTED_CONTEXT/certs}"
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
  "$certs" all
  envsubst "\$MCP_GATEWAY_CLASS \$MCP_GATEWAY_HOST" < "$mcp_dir/gateway/gateway.yaml" | kubectl apply -f -
  kubectl -n mcp-gateway wait gateway/mcp --for=condition=Programmed --timeout=5m

  echo '安装 Kubernetes MCP'
  kubectl create namespace mcp-system --dry-run=client -o yaml | kubectl apply -f -
  kubectl apply -f "$mcp_dir/kubernetes/rbac.yaml"
  kubectl apply -f "$mcp_dir/kubernetes/networkpolicy.yaml"
  kubectl -n mcp-system create configmap kubernetes-mcp-connection \
    --from-file=kubeconfig="$mcp_dir/kubernetes/kubeconfig.yaml" \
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

  envsubst "\$MCP_GATEWAY_HOST" < "$mcp_dir/kubernetes/httproute.yaml" | kubectl apply -f -

  echo '安装 Grafana MCP'
  printf '%s' "$grafana_viewer_token" | kubectl -n mcp-system create secret generic grafana-mcp-backend \
    --from-file=token=/dev/stdin --dry-run=client -o yaml | kubectl apply -f -
  unset grafana_viewer_token
  kubectl apply -f "$mcp_dir/grafana/networkpolicy.yaml"
  helm upgrade --install grafana-mcp grafana-mcp --kube-context "$EXPECTED_CONTEXT" \
    --repo https://grafana-community.github.io/helm-charts --version 0.41.0 \
    --namespace mcp-system --create-namespace \
    --values "$repo_dir/examples/kubernetes/mcp/grafana-values.yaml" \
    --set-string grafana.url="${GRAFANA_URL:?设置 Grafana 实例地址}" \
    --set-string "allowedHosts.extra[0]=$MCP_GATEWAY_HOST" \
    --set-string "allowedHosts.extra[1]=${GRAFANA_MCP_AUTHORITY:-$MCP_GATEWAY_HOST}" \
    --wait --timeout 5m
  envsubst "\$MCP_GATEWAY_HOST" < "$mcp_dir/grafana/httproute.yaml" | kubectl apply -f -

  # The chart injects the backend token as an environment variable. Reload it on a rerun.
  kubectl -n mcp-system rollout restart deployment/grafana-mcp
  kubectl -n mcp-system rollout status deployment/grafana-mcp --timeout=5m
  kubectl -n mcp-system wait httproute/kubernetes-mcp httproute/grafana-mcp \
    --for='jsonpath={.status.parents[0].conditions[?(@.type=="Accepted")].status}=True' --timeout=2m
  kubectl -n mcp-system wait httproute/kubernetes-mcp httproute/grafana-mcp \
    --for='jsonpath={.status.parents[0].conditions[?(@.type=="ResolvedRefs")].status}=True' --timeout=2m
  local server_token
  server_token=$(kubectl -n mcp-system get secret grafana-mcp -o jsonpath='{.data.server-token}')
  [[ -n $server_token ]] || { echo 'grafana-mcp Secret 缺少 server-token。' >&2; exit 1; }
  printf 'Gateway 和两个 MCP 路由已就绪。证书目录：%s\n' "$CERT_DIR"
)

uninstall_release() {
  local name=$1 namespace=$2 release
  release=$(helm list --all --short --filter "^$name$" --kube-context "$EXPECTED_CONTEXT" -n "$namespace")
  if [[ -n $release ]]; then
    helm uninstall "$name" --kube-context "$EXPECTED_CONTEXT" -n "$namespace" --wait --timeout 5m
  fi
}

uninstall_mcp() {
  local crd
  echo '卸载 Kubernetes MCP 和 Grafana MCP'
  crd=$(kubectl get crd httproutes.gateway.networking.k8s.io --ignore-not-found -o name)
  if [[ -n $crd ]]; then
    kubectl -n mcp-system delete httproute kubernetes-mcp grafana-mcp --ignore-not-found
  fi
  uninstall_release grafana-mcp mcp-system
  uninstall_release kubernetes-mcp mcp-system
  kubectl -n mcp-system delete networkpolicy kubernetes-mcp-only-mcp-gateway grafana-mcp-only-mcp-gateway --ignore-not-found
  kubectl -n mcp-system delete secret grafana-mcp-backend grafana-mcp --ignore-not-found
  kubectl -n mcp-system delete configmap kubernetes-mcp-connection --ignore-not-found
  kubectl -n mcp-system delete serviceaccount k8s-ro --ignore-not-found
  kubectl delete clusterrolebinding mcp-readonly --ignore-not-found
  kubectl delete clusterrole mcp-readonly --ignore-not-found

  echo '卸载 MCP Gateway'
  crd=$(kubectl get crd gateways.gateway.networking.k8s.io --ignore-not-found -o name)
  if [[ -n $crd ]]; then
    kubectl -n mcp-gateway delete gateway mcp --ignore-not-found --wait=true --timeout=2m
  fi
  kubectl -n mcp-gateway delete service mcp --ignore-not-found
  kubectl -n mcp-gateway delete secret mcp-gateway-tls --ignore-not-found
  kubectl -n mcp-gateway delete configmap airlock-client-ca --ignore-not-found
  crd=$(kubectl get crd gatewayclasses.gateway.networking.k8s.io --ignore-not-found -o name)
  if [[ -n $crd ]]; then
    kubectl delete gatewayclass envoy-mcp --ignore-not-found
  fi
  crd=$(kubectl get crd envoyproxies.gateway.envoyproxy.io --ignore-not-found -o name)
  if [[ -n $crd ]]; then
    kubectl -n envoy-gateway-system delete envoyproxy mcp-gateway --ignore-not-found
  fi

  echo '卸载 Envoy Gateway'
  uninstall_release eg envoy-gateway-system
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
    mcp-install)
      require_tools kubectl helm openssl envsubst
      select_context "${EXPECTED_CONTEXT:-}"
      install_mcp
      ;;
    mcp-uninstall)
      require_tools kubectl helm
      select_context "${EXPECTED_CONTEXT:-}"
      if confirm_yes "确认从集群 $EXPECTED_CONTEXT 卸载 MCP Server、MCP Gateway 和 Envoy Gateway？"; then
        uninstall_mcp
      else
        echo '已取消卸载。'
      fi
      ;;
    -h|--help|help) usage ;;
    *) usage >&2; exit 1 ;;
  esac
}

main "$@"
