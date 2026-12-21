#!/usr/bin/env bash
# Manage deployment TLS certificates for the MCP Gateway, Airlock, and its databases.
set -euo pipefail

usage() {
  cat <<'EOF'
用法: deploy/kubernetes/pki/certs.sh <命令>

命令:
  request  为 Gateway 生成私钥和 CSR（SAN 为 $MCP_GATEWAY_HOST），交给内部 CA 签发
  sign     用本地 CA 签发 Gateway 服务端证书；首次运行创建 mcp-ca 并加入 ca.crt。
           证书缺失、30 天内到期或 SAN 与 $MCP_GATEWAY_HOST 不符时（重新）签发，沿用原私钥
  client   用专用客户端 CA 签发 Airlock 客户端证书（CN=airlock，clientAuth）
  database-ca <PEM>  导入外部数据库 CA，替换上次导入的证书
  apply    校验全部证书，然后在 MCP 所在集群（当前 kubectl 上下文）创建：
             mcp-gateway/mcp-gateway-tls      Gateway 服务端证书（Secret）
             mcp-gateway/airlock-client-ca    客户端 CA（ConfigMap，键 ca.crt）
           Airlock 在 k8s 里时（AIRLOCK_NAMESPACE 不为 none），再在 AIRLOCK_CONTEXT 创建：
             <ns>/airlock-mcp-client          Airlock 客户端证书（Secret）
             <ns>/airlock-trust               Airlock 信任包 ca.crt（Secret）
  export   Airlock 不在 k8s 里时：把 Airlock 侧的 ca.crt、tls.crt、tls.key 写到
           $CERT_DIR/airlock-host/，再拷到 Airlock 主机（如 /etc/airlock/mcp/）
  data     Chart 内置数据库（postgresql.enabled / redis.enabled）时：用 mcp-ca 签发
           <release>-postgresql、<release>-redis 的服务端证书，并在 Airlock 所在命名空间
           创建 Secret <release>-postgresql-tls、<release>-redis-tls（mcp-ca 已在 ca.crt 中）
  airlock-pki  无 MCP Gateway 场景：仅初始化 CA 与客户端凭据，并在 Airlock 命名空间创建
               <ns>/airlock-mcp-client 和 <ns>/airlock-trust Secret
  status   显示各证书的主题、SAN 和到期时间
  all      sign + client + apply（没有内部 CA 时一次完成）

环境变量:
  MCP_GATEWAY_HOST   Airlock 访问 Gateway 用的域名，也是服务端证书的 SAN（默认 mcp.mcp-gateway.svc.cluster.local）
  EXPECTED_CONTEXT   Gateway 所在集群的 kubectl 上下文，默认当前上下文
  AIRLOCK_NAMESPACE  Airlock 所在命名空间，默认 airlock；Airlock 在集群外时设为 none
  AIRLOCK_CONTEXT    Airlock 所在集群的 kubectl 上下文，默认与 Gateway 相同（独立管理集群时设置）
  AIRLOCK_RELEASE    Airlock 的 Helm release 名，默认 airlock（data 用它确定服务名）
  CLUSTER_DOMAIN     内置数据库服务的 DNS 后缀，默认 cluster.local（与 Helm clusterDomain 一致）
  CERT_DIR           证书目录，默认 /etc/airlock/certs
  CERT_DAYS          服务端证书有效天数，默认 3650
  CLIENT_DAYS        客户端证书有效天数，默认 3650
  RENEW=1            sign/client 忽略到期检查，强制重新签发

使用内部 CA:  certs.sh request → 把 mcp-gateway.csr 交给 CA → 保存为 mcp-gateway.crt，签发 CA 链保存为 gateway-ca.crt
              → certs.sh client → certs.sh apply
没有内部 CA:  certs.sh all
立即重签:  RENEW=1 certs.sh all
Airlock 在集群外主机:  AIRLOCK_NAMESPACE=none certs.sh all，再 certs.sh export
EOF
}

CERT_DIR=${CERT_DIR:-/etc/airlock/certs}
CERT_DAYS=${CERT_DAYS:-3650}
CLIENT_DAYS=${CLIENT_DAYS:-3650}
AIRLOCK_NAMESPACE=${AIRLOCK_NAMESPACE:-airlock}
AIRLOCK_RELEASE=${AIRLOCK_RELEASE:-airlock}
CLUSTER_DOMAIN=${CLUSTER_DOMAIN:-cluster.local}
MCP_GATEWAY_HOST=${MCP_GATEWAY_HOST:-mcp.mcp-gateway.svc.cluster.local}

log() { printf '==> %s\n' "$*"; }
die() { printf '%s\n' "$*" >&2; exit 1; }

host() { [[ -n ${MCP_GATEWAY_HOST:-} ]] || die "请设置 MCP_GATEWAY_HOST"; }

# expiring <cert>: true when the file is missing, expires within 30 days, or RENEW=1.
expiring() {
  [[ ${RENEW:-} == 1 || ! -s $1 ]] || ! openssl x509 -checkend $((30 * 86400)) -noout -in "$1" >/dev/null
}

validate_ca_bundle() {
  if [[ ! -s $1 ]] || ! openssl x509 -noout -in "$1" >/dev/null ||
    ! openssl crl2pkcs7 -nocrl -certfile "$1" -out /dev/null; then
    die "无效的 PEM 信任包：$1"
  fi
}

rebuild_trust() {
  local file bundle have_ca=false
  bundle=$tmp/ca.crt
  : > "$bundle"
  for file in mcp-ca.crt gateway-ca.crt database-ca.crt; do
    [[ -e $file ]] || continue
    validate_ca_bundle "$file"
    cat -- "$file" >> "$bundle"
    printf '\n' >> "$bundle"
    have_ca=true
  done
  [[ $have_ca == true ]] || die "缺少 CA 证书：请先运行 certs.sh sign，或导入 gateway-ca.crt"
  mv -fT -- "$bundle" ca.crt
}

import_database_ca() {
  [[ -s $1 ]] || die "数据库 CA 文件为空或不存在：$1"
  cp -- "$1" "$tmp/database-ca.crt"
  validate_ca_bundle "$tmp/database-ca.crt"
  mv -fT -- "$tmp/database-ca.crt" database-ca.crt
}

select_contexts() {
  command -v kubectl >/dev/null || die "需要 kubectl"
  gateway_context=${EXPECTED_CONTEXT:-}
  if [[ -z $gateway_context ]]; then
    gateway_context=$(kubectl config current-context) || die "kubeconfig 没有当前 context"
  fi
  [[ -n $gateway_context ]] || die "kubeconfig 没有当前 context"
  airlock_context=${AIRLOCK_CONTEXT:-$gateway_context}
}

verify_key_pair() {
  local cert_key private_key
  cert_key=$(openssl x509 -in "$1" -noout -pubkey)
  private_key=$(openssl pkey -in "$2" -pubout)
  [[ -n $cert_key && $cert_key == "$private_key" ]] || die "证书与私钥不匹配：$1 / $2"
}

new_ca() { # new_ca <name> <CN>
  [[ -s $1.key ]] && return
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
    -subj "/CN=$2" -keyout "$1.key" -out "$1.crt" 2>/dev/null
  log "已创建 CA $1.crt（有效 10 年，$1.key 只保存在 $CERT_DIR）"
}

request() {
  host
  if [[ ! -e mcp-gateway.key ]]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$tmp/mcp-gateway.key" 2>/dev/null
    mv -fT -- "$tmp/mcp-gateway.key" mcp-gateway.key
  fi
  openssl req -new -key mcp-gateway.key -out "$tmp/mcp-gateway.csr" \
    -subj "/CN=$MCP_GATEWAY_HOST" -addext "subjectAltName=DNS:$MCP_GATEWAY_HOST"
  mv -fT -- "$tmp/mcp-gateway.csr" mcp-gateway.csr
  log "已生成 mcp-gateway.key 和 mcp-gateway.csr（SAN $MCP_GATEWAY_HOST）"
}

sign() {
  host
  new_ca mcp-ca airlock-mcp-ca
  rebuild_trust
  if ! expiring mcp-gateway.crt && openssl x509 -noout -checkhost "$MCP_GATEWAY_HOST" -in mcp-gateway.crt | grep -q 'does match'; then
    log "mcp-gateway.crt 有效期超过 30 天，跳过（RENEW=1 强制重签）"
    return
  fi
  request
  openssl x509 -req -days "$CERT_DAYS" -in mcp-gateway.csr -CA mcp-ca.crt -CAkey mcp-ca.key \
    -CAcreateserial -out mcp-gateway.crt 2>/dev/null -extfile <(printf '%s\n' \
      "basicConstraints=CA:FALSE" "keyUsage=digitalSignature,keyEncipherment" \
      "extendedKeyUsage=serverAuth" "subjectAltName=DNS:$MCP_GATEWAY_HOST")
  log "已签发 mcp-gateway.crt（SAN $MCP_GATEWAY_HOST，$CERT_DAYS 天）"
}

client() {
  new_ca client-ca airlock-client-ca
  if ! expiring airlock-client.crt; then
    log "airlock-client.crt 有效期超过 30 天，跳过（RENEW=1 强制重签）"
    return
  fi
  [[ -s airlock-client.key ]] || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out airlock-client.key
  openssl req -new -key airlock-client.key -subj "/CN=airlock" -out airlock-client.csr
  openssl x509 -req -days "$CLIENT_DAYS" -in airlock-client.csr -CA client-ca.crt -CAkey client-ca.key \
    -CAcreateserial -out airlock-client.crt 2>/dev/null -extfile <(printf '%s\n' \
      "basicConstraints=CA:FALSE" "keyUsage=digitalSignature" "extendedKeyUsage=clientAuth")
  log "已签发 airlock-client.crt（CN=airlock，$CLIENT_DAYS 天）"
}

# verify: the Gateway certificate matches the host and chains to ca.crt; the
# client certificate chains to client-ca.
verify() {
  local file
  rebuild_trust
  for file in mcp-gateway.crt mcp-gateway.key client-ca.crt airlock-client.crt airlock-client.key; do
    [[ -s $file ]] || die "缺少 $CERT_DIR/$file"
  done
  verify_key_pair mcp-gateway.crt mcp-gateway.key
  verify_key_pair airlock-client.crt airlock-client.key
  openssl verify -purpose sslserver -verify_hostname "$MCP_GATEWAY_HOST" -CAfile ca.crt \
    -untrusted mcp-gateway.crt mcp-gateway.crt >/dev/null
  openssl verify -purpose sslclient -CAfile client-ca.crt airlock-client.crt >/dev/null
  log "证书校验通过：Gateway 证书匹配 $MCP_GATEWAY_HOST 且由 ca.crt 信任，客户端证书由 client-ca 签发"
}

apply() {
  host
  select_contexts
  verify

  kubectl --context "$gateway_context" create namespace mcp-gateway --dry-run=client -o yaml | kubectl --context "$gateway_context" apply -f - >/dev/null
  kubectl --context "$gateway_context" -n mcp-gateway create secret tls mcp-gateway-tls --cert=mcp-gateway.crt --key=mcp-gateway.key \
    --dry-run=client -o yaml | kubectl --context "$gateway_context" apply -f - >/dev/null
  kubectl --context "$gateway_context" -n mcp-gateway create configmap airlock-client-ca --from-file=ca.crt=client-ca.crt \
    --dry-run=client -o yaml | kubectl --context "$gateway_context" apply -f - >/dev/null
  log "已更新 mcp-gateway/mcp-gateway-tls、mcp-gateway/airlock-client-ca"

  if [[ $AIRLOCK_NAMESPACE == none ]]; then
    log "AIRLOCK_NAMESPACE=none：Airlock 不在 k8s 里，运行 certs.sh export 取得 Airlock 侧证书"
    return
  fi
  local ns=$AIRLOCK_NAMESPACE
  local -a ctx=(--context "$airlock_context")
  kubectl "${ctx[@]}" create namespace "$ns" --dry-run=client -o yaml | kubectl "${ctx[@]}" apply -f - >/dev/null
  kubectl "${ctx[@]}" -n "$ns" create secret tls airlock-mcp-client --cert=airlock-client.crt --key=airlock-client.key \
    --dry-run=client -o yaml | kubectl "${ctx[@]}" apply -f - >/dev/null
  kubectl "${ctx[@]}" -n "$ns" create secret generic airlock-trust --from-file=ca.crt=ca.crt \
    --dry-run=client -o yaml | kubectl "${ctx[@]}" apply -f - >/dev/null
  log "已更新 $airlock_context:$ns/airlock-mcp-client、$ns/airlock-trust"
}

# data issues server certificates for the chart's built-in PostgreSQL and
# Redis, signed by mcp-ca (already in the ca.crt trust bundle Airlock mounts),
# and stores them next to Airlock. Re-signs on expiry or a SAN change.
data() {
  [[ $AIRLOCK_NAMESPACE != none ]] || die "AIRLOCK_NAMESPACE=none：集群外主机用 SQLite，不需要内置数据库"
  select_contexts
  if [[ ! -s mcp-ca.key || ! -s mcp-ca.crt ]]; then
    new_ca mcp-ca airlock-mcp-ca
  fi
  rebuild_trust
  local ns=$AIRLOCK_NAMESPACE store name fqdn
  local -a ctx=(--context "$airlock_context")
  kubectl "${ctx[@]}" create namespace "$ns" --dry-run=client -o yaml | kubectl "${ctx[@]}" apply -f - >/dev/null
  for store in postgresql redis; do
    name=$AIRLOCK_RELEASE-$store
    fqdn=$name.$ns.svc.$CLUSTER_DOMAIN
    if expiring "data-$store.crt" || ! openssl x509 -noout -checkhost "$fqdn" -in "data-$store.crt" | grep -q 'does match'; then
      [[ -s data-$store.key ]] || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "data-$store.key"
      openssl req -new -key "data-$store.key" -subj "/CN=$fqdn" -out "data-$store.csr"
      openssl x509 -req -days "$CERT_DAYS" -in "data-$store.csr" -CA mcp-ca.crt -CAkey mcp-ca.key \
        -CAcreateserial -out "data-$store.crt" 2>/dev/null -extfile <(printf '%s\n' \
          "basicConstraints=CA:FALSE" "keyUsage=digitalSignature,keyEncipherment" "extendedKeyUsage=serverAuth" \
          "subjectAltName=DNS:$fqdn,DNS:$name.$ns.svc,DNS:$name.$ns,DNS:$name")
      log "已签发 data-$store.crt（SAN $fqdn，$CERT_DAYS 天）"
    fi
    openssl verify -purpose sslserver -verify_hostname "$fqdn" -CAfile ca.crt "data-$store.crt" >/dev/null
    verify_key_pair "data-$store.crt" "data-$store.key"
    kubectl "${ctx[@]}" -n "$ns" create secret tls "$name-tls" --cert="data-$store.crt" --key="data-$store.key" \
      --dry-run=client -o yaml | kubectl "${ctx[@]}" apply -f - >/dev/null
  done
  log "已更新 $airlock_context:$ns/$AIRLOCK_RELEASE-postgresql-tls、$ns/$AIRLOCK_RELEASE-redis-tls"
}

# airlock-pki provisions only the Airlock-side trust bundle and client secret
# (used when Airlock runs in HA mode without an MCP Gateway).
airlock_pki() {
  [[ $AIRLOCK_NAMESPACE != none ]] || die "AIRLOCK_NAMESPACE=none：无需在 k8s 创建 Airlock Secret"
  select_contexts
  new_ca mcp-ca airlock-mcp-ca
  rebuild_trust
  client
  local ns=$AIRLOCK_NAMESPACE
  local -a ctx=(--context "$airlock_context")
  kubectl "${ctx[@]}" create namespace "$ns" --dry-run=client -o yaml | kubectl "${ctx[@]}" apply -f - >/dev/null
  kubectl "${ctx[@]}" -n "$ns" create secret tls airlock-mcp-client --cert=airlock-client.crt --key=airlock-client.key \
    --dry-run=client -o yaml | kubectl "${ctx[@]}" apply -f - >/dev/null
  kubectl "${ctx[@]}" -n "$ns" create secret generic airlock-trust --from-file=ca.crt=ca.crt \
    --dry-run=client -o yaml | kubectl "${ctx[@]}" apply -f - >/dev/null
  log "已更新 $airlock_context:$ns/airlock-mcp-client、$ns/airlock-trust（无 Gateway 模式）"
}

# export writes Airlock's side for a host outside Kubernetes. The file names
# match the Kubernetes mounts (tls.crt, tls.key, ca.crt), so seed.yaml
# only changes its directory.
export_host() {
  host
  verify
  mkdir -p airlock-host
  cp ca.crt airlock-host/ca.crt
  cp airlock-client.crt airlock-host/tls.crt
  cp airlock-client.key airlock-host/tls.key
  log "已写入 $CERT_DIR/airlock-host/{ca.crt,tls.crt,tls.key}；拷到 Airlock 主机，例如:"
  printf '    sudo install -d -o 65532 -g 65532 -m 700 /etc/airlock/mcp\n'
  printf '    sudo install -o 65532 -g 65532 -m 600 %s/airlock-host/* /etc/airlock/mcp/\n' "$CERT_DIR"
}

status() {
  local label file
  for label in gateway:mcp-gateway.crt client:airlock-client.crt client-ca:client-ca.crt mcp-ca:mcp-ca.crt; do
    file=${label#*:}
    if [[ ! -s $file ]]; then
      printf '%-10s 未签发\n' "${label%%:*}"
      continue
    fi
    printf '%-10s %s | %s | 到期 %s\n' "${label%%:*}" \
      "$(openssl x509 -noout -subject -nameopt oneline -in "$file" | sed 's/^subject= *//')" \
      "$(openssl x509 -noout -ext subjectAltName -in "$file" 2>/dev/null | tail -n +2 | xargs)" \
      "$(openssl x509 -noout -enddate -in "$file" | cut -d= -f2)"
  done
}

main() {
  local command=${1:-}
  [[ -n $command ]] || { usage; exit 1; }
  local database_ca
  case $command in
    -h|--help|help|request|sign|client|apply|export|data|airlock-pki|status|all)
      [[ $# == 1 ]] || die "命令不接受其他参数"
      ;;
    database-ca)
      [[ $# == 2 ]] || die "用法为 certs.sh database-ca <PEM>"
      database_ca=$2
      [[ $database_ca == /* ]] || database_ca=$PWD/$database_ca
      ;;
    *) usage >&2; exit 1 ;;
  esac
  case $command in -h | --help | help) usage; return ;; esac

  command -v openssl >/dev/null || die "需要 openssl"
  umask 077
  mkdir -p "$CERT_DIR"
  cd "$CERT_DIR"
  tmp=$(mktemp -d .certs.XXXXXXXX)
  trap 'rm -rf "$tmp"' EXIT

  case $command in
    request) request ;;
    sign) sign ;;
    client) client ;;
    apply) apply ;;
    export) export_host ;;
    data) data ;;
    airlock-pki) airlock_pki ;;
    database-ca) import_database_ca "$database_ca" ;;
    status) status ;;
    all)
      sign
      client
      apply
      ;;
  esac
}

main "$@"
