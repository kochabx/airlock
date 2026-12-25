#!/usr/bin/env bash
# Kubernetes deployment target for Airlock and optional MCP servers.

K8S_DRIVER_DIR=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=/dev/null
source "$K8S_DRIVER_DIR/gateway.sh"
# shellcheck source=/dev/null
source "$K8S_DRIVER_DIR/state.sh"

DEFAULT_CERT_DIR=/etc/airlock/certs
DEFAULT_AIRLOCK_REPO=ghcr.io/kochabx/airlock

_k8s_init_env() {
  export AIRLOCK_NAMESPACE=${AIRLOCK_NAMESPACE:-airlock}
  export AIRLOCK_RELEASE=${AIRLOCK_RELEASE:-airlock}
  export AIRLOCK_CONTEXT="$EXPECTED_CONTEXT"
  export CLUSTER_DOMAIN=${CLUSTER_DOMAIN:-cluster.local}
  export CERT_DIR="${CERT_DIR:-$DEFAULT_CERT_DIR}"
  export MCP_GATEWAY_HOST="${MCP_GATEWAY_HOST:-mcp.mcp-gateway.svc.cluster.local}"
  [[ "$MCP_GATEWAY_HOST" =~ ^[a-z0-9][a-z0-9.-]*[a-z0-9]$ ]] ||
    die 'MCP_GATEWAY_HOST 必须是证书使用的 DNS 名称，不能带端口。'
  install -d -m 700 "$CERT_DIR"
}

_k8s_prompt_mcps() {
  if [[ ${MCPS_SET:-false} == true ]]; then
    mcp_parse_csv "${MCPS_ARG:-}"
    return 0
  fi
  if [[ ${AUTO_YES:-false} == true ]]; then
    SELECTED_MCPS=()
    return 0
  fi
  printf '\n%s可选 MCP 模块：%s\n' "${C_BOLD}${C_CYAN}" "${C_RESET}"
  mcp_list_available
  local reply
  read -rp '选择要安装的 MCP（逗号分隔，或输入 all / none） [none]: ' reply
  mcp_parse_csv "${reply:-none}"
}

_k8s_prompt_profile_and_storage() {
  if [[ -z ${PROFILE:-} ]]; then
    if [[ ${AUTO_YES:-false} == true ]]; then
      PROFILE=ha
    else
      read -rp '部署形态 ha（生产多副本+PG/Redis）/ standalone（单副本 SQLite） [ha]: ' PROFILE
      PROFILE=${PROFILE:-ha}
    fi
  fi
  case "$PROFILE" in
    ha|standalone) ;;
    *) die '部署形态请输入 ha 或 standalone。' ;;
  esac

  if [[ $PROFILE == standalone ]]; then
    if [[ -n ${STORAGE:-} && $STORAGE != sqlite ]]; then
      die 'standalone 模式固定使用 SQLite，不支持指定其他 --storage。'
    fi
    STORAGE=sqlite
    if [[ -z ${RUNNER_ENABLED:-} ]]; then
      RUNNER_ENABLED=false
    fi
  else
    if [[ -z ${STORAGE:-} ]]; then
      if [[ ${AUTO_YES:-false} == true ]]; then
        STORAGE=builtin
      else
        read -rp '存储模式 builtin（内置 PG+Redis）/ external（外部 TLS PG+Redis） [builtin]: ' STORAGE
        STORAGE=${STORAGE:-builtin}
      fi
    fi
    case "$STORAGE" in
      builtin|external) ;;
      *) die 'ha 模式下存储模式请输入 builtin 或 external。' ;;
    esac
    if [[ -z ${RUNNER_ENABLED:-} ]]; then
      RUNNER_ENABLED=true
    fi
  fi

  local nodes
  nodes=$(cluster_node_count)
  if [[ ${SINGLE_NODE:-false} != true && "$nodes" =~ ^[0-9]+$ && $nodes -le 1 ]]; then
    warn "检测到集群仅 $nodes 个节点，自动启用单节点调度适配（--single-node）。"
    SINGLE_NODE=true
  fi
  SINGLE_NODE=${SINGLE_NODE:-false}
}

_k8s_sync_runtime_and_deploy() {
  local chart="$REPO_ROOT/charts"
  local examples="$REPO_ROOT/examples/kubernetes"
  local certs="$DEPLOY_ROOT/kubernetes/pki/certs.sh"
  local -a mcps=("$@")

  local existing_airlock existing_db
  existing_airlock=$(kubectl -n "$AIRLOCK_NAMESPACE" get configmap airlock-config --ignore-not-found -o name)
  if [[ -n "$existing_airlock" && $PROFILE == ha ]]; then
    existing_db=$(kubectl -n "$AIRLOCK_NAMESPACE" get sts airlock-postgresql --ignore-not-found -o name)
    if [[ ( "$STORAGE" == builtin && -z "$existing_db" ) ||
          ( "$STORAGE" == external && -n "$existing_db" ) ]]; then
      die '现有安装使用不同的存储模式，请先完成数据库迁移或卸载后重装。'
    fi
  fi

  local -a storage_flags=() pull_flags=() extra_flags=()
  if [[ $PROFILE == ha ]]; then
    case "$STORAGE" in
      builtin) storage_flags=(--set postgresql.enabled=true --set redis.enabled=true) ;;
      external) storage_flags=(--set postgresql.enabled=false --set redis.enabled=false) ;;
    esac
    extra_flags+=(-f "$examples/helm/airlock-values.yaml")
    if [[ $SINGLE_NODE == true ]]; then
      extra_flags+=(--set replicaCount=1 --set-json 'topologySpreadConstraints=[]')
    fi
  else
    storage_flags=(--set profile=standalone --set ui.enabled=true)
    if [[ $GATEWAY_ENABLED == true ]]; then
      storage_flags+=(--set mtls.enabled=true)
    fi
  fi

  if [[ $RUNNER_ENABLED == true ]]; then
    extra_flags+=(--set runner.enabled=true)
  else
    extra_flags+=(--set runner.enabled=false)
  fi

  local database_ca="" redis_address="" postgres_dsn="" redis_password=""
  if [[ $PROFILE == ha && $STORAGE == external ]]; then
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
      die 'PostgreSQL DSN 需配置 sslmode=verify-full 和 sslrootcert=/etc/airlock-trust/ca.crt。'
    fi
    [[ -n $redis_password ]] || die 'Redis 密码不能为空。'
    "$certs" database-ca "$database_ca"
  fi

  local pull_secret=""
  if [[ ${AUTO_YES:-false} != true && -z ${IMAGE_PULL_SECRET:-} ]]; then
    read -rp '镜像拉取 Secret（airlock 命名空间，公开或本地镜像留空）: ' pull_secret
  else
    pull_secret=${IMAGE_PULL_SECRET:-}
  fi
  if [[ -n "$pull_secret" ]]; then
    [[ $pull_secret =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || die '镜像拉取 Secret 名称格式无效。'
    kubectl -n "$AIRLOCK_NAMESPACE" get secret "$pull_secret" -o name
    pull_flags=(--set-string "imagePullSecrets[0].name=$pull_secret")
  fi

  # Install Gateway & enabled MCPs (or DB-only PKI if no MCPs).
  if [[ $GATEWAY_ENABLED == true ]]; then
    install_gateway
    local m
    for m in "${mcps[@]}"; do
      [[ -n $m ]] || continue
      mcp_call "$m" k8s_install
    done
  fi

  if [[ $PROFILE == ha ]]; then
    if [[ $GATEWAY_ENABLED != true ]]; then
      "$certs" airlock-pki
    fi
    if [[ $STORAGE == builtin ]]; then
      "$certs" data
    fi
  fi

  kubectl create namespace "$AIRLOCK_NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -

  # Build airlock-runtime Secret.
  local existing_runtime key m env_lines
  existing_runtime=$(kubectl -n "$AIRLOCK_NAMESPACE" get secret airlock-runtime --ignore-not-found -o name)
  if [[ -n "$existing_runtime" ]]; then
    key=$(kubectl -n "$AIRLOCK_NAMESPACE" get secret airlock-runtime -o jsonpath='{.data.AIRLOCK_SECRET_KEY}' | base64 -d || true)
    [[ -n $key ]] || die '现有 airlock-runtime 缺少 AIRLOCK_SECRET_KEY，请恢复原密钥后重试。'
  else
    key=$(openssl rand -hex 32)
  fi

  local -a mcp_env_keys=()
  local env_line
  printf 'AIRLOCK_SECRET_KEY=%s\n' "$key" > "$work_dir/runtime.env"
  for m in "${mcps[@]}"; do
    [[ -n $m ]] || continue
    env_lines=$(mcp_call "$m" env || true)
    if [[ -n $env_lines ]]; then
      printf '%s\n' "$env_lines" >> "$work_dir/runtime.env"
      while IFS= read -r env_line; do
        [[ $env_line == *=* ]] && mcp_env_keys+=("${env_line%%=*}")
      done <<< "$env_lines"
    fi
  done
  if [[ $PROFILE == ha && $STORAGE == external ]]; then
    printf 'AIRLOCK_PLANS_DSN=%s\nAIRLOCK_REDIS_PASSWORD=%s\n' "$postgres_dsn" "$redis_password" >> "$work_dir/runtime.env"
  fi
  unset key postgres_dsn redis_password

  kubectl -n "$AIRLOCK_NAMESPACE" create secret generic airlock-runtime --from-env-file="$work_dir/runtime.env" \
    --dry-run=client -o yaml | kubectl apply --server-side --field-manager=airlock-deploy -f -
  rm -f "$work_dir/runtime.env"

  if [[ $PROFILE == ha ]]; then
    local target_redis_addr builtin_pg=false
    if [[ $STORAGE == builtin ]]; then
      target_redis_addr="${AIRLOCK_RELEASE}-redis.${AIRLOCK_NAMESPACE}.svc.${CLUSTER_DOMAIN}:6379"
      builtin_pg=true
    else
      target_redis_addr=$redis_address
    fi
    _k8s_render_ha_airlock_yaml "$work_dir/airlock.yaml" "$target_redis_addr" "$builtin_pg" "${mcp_env_keys[@]}"
    storage_flags+=(--set-file "config.airlock\.yaml=$work_dir/airlock.yaml")
  fi

  # Build dynamic seed.yaml.
  local -a seed_flags=()
  render_seed_yaml "$work_dir/seed.yaml" "$MCP_GATEWAY_HOST" "${mcps[@]}"
  if [[ -s "$work_dir/seed.yaml" ]]; then
    seed_flags=(--set-file "config.seed\.yaml=$work_dir/seed.yaml")
  fi

  helm upgrade --install "$AIRLOCK_RELEASE" "$chart" \
    --kube-context "$EXPECTED_CONTEXT" -n "$AIRLOCK_NAMESPACE" \
    "${extra_flags[@]}" "${storage_flags[@]}" "${pull_flags[@]}" \
    "${AIRLOCK_IMAGE_FLAGS[@]}" "${seed_flags[@]}" \
    --wait --timeout 10m

  if [[ -n "$existing_airlock" ]]; then
    kubectl -n "$AIRLOCK_NAMESPACE" rollout restart "deployment/$AIRLOCK_RELEASE"
  fi

  local mcps_csv
  mcps_csv=$(IFS=,; echo "${mcps[*]}")
  state_save "$mcps_csv"
  check_airlock
}

_k8s_sync_airlock_runtime() {
  local chart="$REPO_ROOT/charts"
  local -a mcps=("$@")

  local key
  key=$(kubectl -n "$AIRLOCK_NAMESPACE" get secret airlock-runtime -o jsonpath='{.data.AIRLOCK_SECRET_KEY}' | base64 -d || true)
  [[ -n $key ]] || die '现有 airlock-runtime 缺少 AIRLOCK_SECRET_KEY，请恢复原密钥后重试。'

  local -a mcp_env_keys=()
  local m env_lines env_line
  printf 'AIRLOCK_SECRET_KEY=%s\n' "$key" > "$work_dir/runtime.env"
  for m in ${mcps[@]+"${mcps[@]}"}; do
    [[ -n $m ]] || continue
    env_lines=$(mcp_call "$m" env || true)
    if [[ -n $env_lines ]]; then
      printf '%s\n' "$env_lines" >> "$work_dir/runtime.env"
      while IFS= read -r env_line; do
        [[ $env_line == *=* ]] && mcp_env_keys+=("${env_line%%=*}")
      done <<< "$env_lines"
    fi
  done

  local postgres_dsn="" redis_password=""
  if [[ $PROFILE == ha && $STORAGE == external ]]; then
    postgres_dsn=$(kubectl -n "$AIRLOCK_NAMESPACE" get secret airlock-runtime -o jsonpath='{.data.AIRLOCK_PLANS_DSN}' | base64 -d || true)
    redis_password=$(kubectl -n "$AIRLOCK_NAMESPACE" get secret airlock-runtime -o jsonpath='{.data.AIRLOCK_REDIS_PASSWORD}' | base64 -d || true)
    [[ -n $postgres_dsn ]] || die '现有 airlock-runtime 缺少 AIRLOCK_PLANS_DSN。'
    [[ -n $redis_password ]] || die '现有 airlock-runtime 缺少 AIRLOCK_REDIS_PASSWORD。'
    printf 'AIRLOCK_PLANS_DSN=%s\nAIRLOCK_REDIS_PASSWORD=%s\n' "$postgres_dsn" "$redis_password" >> "$work_dir/runtime.env"
  fi
  unset key postgres_dsn redis_password

  kubectl -n "$AIRLOCK_NAMESPACE" create secret generic airlock-runtime --from-env-file="$work_dir/runtime.env" \
    --dry-run=client -o yaml | kubectl apply --server-side --field-manager=airlock-deploy -f -
  rm -f "$work_dir/runtime.env"

  local -a upgrade_flags=()
  if [[ $PROFILE == ha ]]; then
    local target_redis_addr builtin_pg=false
    if [[ $STORAGE == builtin ]]; then
      target_redis_addr="${AIRLOCK_RELEASE}-redis.${AIRLOCK_NAMESPACE}.svc.${CLUSTER_DOMAIN}:6379"
      builtin_pg=true
    else
      target_redis_addr=$(kubectl -n "$AIRLOCK_NAMESPACE" get configmap "${AIRLOCK_RELEASE}-config" \
        -o jsonpath='{.data.airlock\.yaml}' | awk '
          /^[[:space:]]*redis:[[:space:]]*$/ { in_redis=1; next }
          in_redis && /^[[:space:]]*address:[[:space:]]*/ {
            sub(/^[[:space:]]*address:[[:space:]]*/, "")
            gsub(/^["'\'']|["'\'']$/, "")
            print
            exit
          }
          in_redis && /^[^[:space:]]/ { in_redis=0 }
        ')
      [[ -n $target_redis_addr ]] || die '无法从现有 ConfigMap 读取 Redis 地址。'
    fi
    _k8s_render_ha_airlock_yaml "$work_dir/airlock.yaml" "$target_redis_addr" "$builtin_pg" ${mcp_env_keys[@]+"${mcp_env_keys[@]}"}
    upgrade_flags+=(--set-file "config.airlock\.yaml=$work_dir/airlock.yaml")
  else
    if [[ $GATEWAY_ENABLED == true ]]; then
      upgrade_flags+=(--set mtls.enabled=true)
    else
      upgrade_flags+=(--set mtls.enabled=false)
    fi
  fi

  render_seed_yaml "$work_dir/seed.yaml" "$MCP_GATEWAY_HOST" ${mcps[@]+"${mcps[@]}"}
  if [[ -s "$work_dir/seed.yaml" ]]; then
    upgrade_flags+=(--set-file "config.seed\.yaml=$work_dir/seed.yaml")
  else
    upgrade_flags+=(--set-string "config.seed\.yaml=")
  fi

  helm upgrade "$AIRLOCK_RELEASE" "$chart" \
    --kube-context "$EXPECTED_CONTEXT" -n "$AIRLOCK_NAMESPACE" \
    --reuse-values "${upgrade_flags[@]}" --wait --timeout 10m

  kubectl -n "$AIRLOCK_NAMESPACE" rollout restart "deployment/$AIRLOCK_RELEASE"

  local mcps_csv
  mcps_csv=$(IFS=,; echo "${mcps[*]}")
  state_save "$mcps_csv"
  check_airlock
}

_k8s_render_ha_airlock_yaml() {
  local out_file=$1 redis_addr=$2 builtin_pg=$3
  shift 3
  local -a env_keys=("$@")
  local base="$REPO_ROOT/charts/files/airlock-ha.yaml"

  awk -v redis_addr="$redis_addr" -v builtin_pg="$builtin_pg" '
    /^secrets:$/ { skip=1; next }
    skip && /^  / { next }
    skip { skip=0 }
    {
      gsub(/redis\.airlock-data\.svc\.cluster\.local:6379/, redis_addr)
      print
      if (builtin_pg == "true" && $0 ~ /^[[:space:]]*dsn: "\$\{AIRLOCK_PLANS_DSN\}"/) {
        print "    password: \"${AIRLOCK_POSTGRES_PASSWORD}\""
      }
    }
  ' "$base" > "$out_file"

  if [[ ${#env_keys[@]} -gt 0 ]]; then
    {
      printf 'secrets:\n  env:\n'
      local k
      for k in "${env_keys[@]}"; do
        printf '    %s: %s\n' "$k" "$k"
      done
    } >> "$out_file"
  fi
}

check_airlock() {
  local runner
  runner=$(kubectl -n "$AIRLOCK_NAMESPACE" get deployment "${AIRLOCK_RELEASE}-runner" --ignore-not-found -o name)
  if [[ -n $runner ]]; then
    kubectl -n "$AIRLOCK_NAMESPACE" rollout status "$runner" --timeout=10m
  fi
  kubectl -n "$AIRLOCK_NAMESPACE" rollout status "deployment/$AIRLOCK_RELEASE" --timeout=10m
  kubectl -n "$AIRLOCK_NAMESPACE" exec "deployment/$AIRLOCK_RELEASE" -- airlock check -c /etc/airlock/airlock.yaml
}

_k8s_preflight_files() {
  local -a mcps=("$@")
  local f m
  [[ -x "$DEPLOY_ROOT/kubernetes/pki/certs.sh" ]] || die '找不到可执行脚本：deploy/kubernetes/pki/certs.sh'
  [[ -f "$REPO_ROOT/charts/Chart.yaml" ]] || die '找不到 Helm Chart：charts/Chart.yaml'
  if [[ ${PROFILE:-} == ha ]]; then
    for f in "$REPO_ROOT/examples/kubernetes/helm/airlock-values.yaml" "$REPO_ROOT/charts/files/airlock-ha.yaml"; do
      [[ -f $f ]] || die "缺少 HA 部署所需文件：$f"
    done
  fi
  if [[ ${GATEWAY_ENABLED:-false} == true ]]; then
    for f in "$DEPLOY_ROOT/kubernetes/gateway/envoy-gateway.yaml" "$DEPLOY_ROOT/kubernetes/gateway/gateway.yaml"; do
      [[ -f $f ]] || die "缺少 Gateway 部署所需文件：$f"
    done
  fi
  for m in "${mcps[@]}"; do
    [[ -n $m ]] || continue
    if mcp_has_hook "$m" preflight; then
      mcp_call "$m" preflight
    fi
  done
}

driver_install() {
  local chart="$REPO_ROOT/charts"
  local certs="$DEPLOY_ROOT/kubernetes/pki/certs.sh"
  [[ -x "$certs" && -f "$chart/Chart.yaml" ]] || die '找不到部署脚本或 Helm Chart，请使用完整的仓库检出。'

  require_tools kubectl helm openssl envsubst base64
  select_context "${EXPECTED_CONTEXT:-}"
  kubectl get nodes >/dev/null

  _k8s_init_env
  read_airlock_image "$DEFAULT_AIRLOCK_REPO"
  _k8s_prompt_profile_and_storage
  _k8s_prompt_mcps

  if [[ ${#SELECTED_MCPS[@]} -gt 0 ]]; then
    GATEWAY_ENABLED=true
  else
    GATEWAY_ENABLED=false
  fi

  _k8s_preflight_files "${SELECTED_MCPS[@]}"

  local m
  for m in "${SELECTED_MCPS[@]}"; do
    mcp_call "$m" prompt
  done

  work_dir=$(mktemp -d)
  trap 'rm -rf "${work_dir:-}"' EXIT

  _k8s_sync_runtime_and_deploy "${SELECTED_MCPS[@]}"
  printf '\n'
  ok '部署通过检查。首次登录按 deploy/kubernetes/README.md 的初始化步骤创建管理员、绑定 TOTP 和审核工具。'
}

driver_upgrade() {
  local target=${1:-all}
  require_tools kubectl helm
  select_context "${EXPECTED_CONTEXT:-}"
  _k8s_init_env

  work_dir=$(mktemp -d)
  trap 'rm -rf "${work_dir:-}"' EXIT

  local -a installed_mcps=()
  if state_load; then
    mcp_parse_csv "${STATE_MCPS:-}"
    installed_mcps=(${SELECTED_MCPS[@]+"${SELECTED_MCPS[@]}"})
    GATEWAY_ENABLED=${STATE_GATEWAY_ENABLED:-false}
    MCP_GATEWAY_HOST=${STATE_MCP_GATEWAY_HOST:-$MCP_GATEWAY_HOST}
  else
    # Fallback for legacy installs without state ConfigMap.
    installed_mcps=(kubernetes grafana)
    GATEWAY_ENABLED=true
  fi

  local norm_target
  norm_target=$(mcp_normalize_name "$target")

  local -a targets=()
  case "$target" in
    all)
      [[ $GATEWAY_ENABLED == true ]] && targets+=(gateway)
      targets+=("${installed_mcps[@]}" airlock)
      ;;
    mcp)
      [[ $GATEWAY_ENABLED == true ]] && targets+=(gateway)
      targets+=("${installed_mcps[@]}")
      ;;
    gateway|mcp-gateway)
      targets=(gateway)
      ;;
    airlock)
      targets=(airlock)
      ;;
    *)
      if mcp_is_registered "$norm_target"; then
        targets=("$norm_target")
      else
        die "未知升级目标：$target（可选：all, airlock, gateway, mcp, ${MCP_REGISTERED[*]}）"
      fi
      ;;
  esac

  local t repository
  for t in "${targets[@]}"; do
    if [[ $t == airlock ]]; then
      helm status "$AIRLOCK_RELEASE" --kube-context "$EXPECTED_CONTEXT" -n "$AIRLOCK_NAMESPACE" >/dev/null ||
        die "无法读取 $AIRLOCK_NAMESPACE/$AIRLOCK_RELEASE。"
      repository=$(kubectl -n "$AIRLOCK_NAMESPACE" get deployment "$AIRLOCK_RELEASE" \
        -o jsonpath='{.spec.template.spec.containers[?(@.name=="gateway")].image}')
      repository=${repository%%@*}
      [[ ${repository##*/} == *:* ]] && repository=${repository%:*}
      read_airlock_image "${repository:-$DEFAULT_AIRLOCK_REPO}"
    fi
  done

  for t in "${targets[@]}"; do
    log "升级 $t"
    case "$t" in
      gateway)
        deploy_envoy upgrade
        kubectl -n mcp-gateway wait gateway/mcp --for=condition=Programmed --timeout=5m
        ;;
      airlock)
        local -a seed_flags=()
        render_seed_yaml "$work_dir/seed.yaml" "$MCP_GATEWAY_HOST" ${installed_mcps[@]+"${installed_mcps[@]}"}
        if [[ -s "$work_dir/seed.yaml" ]]; then
          seed_flags=(--set-file "config.seed\.yaml=$work_dir/seed.yaml")
        else
          seed_flags=(--set-string "config.seed\.yaml=")
        fi
        helm upgrade "$AIRLOCK_RELEASE" "$REPO_ROOT/charts" \
          --kube-context "$EXPECTED_CONTEXT" -n "$AIRLOCK_NAMESPACE" \
          --reuse-values "${AIRLOCK_IMAGE_FLAGS[@]}" "${seed_flags[@]}" --wait --timeout 10m
        check_airlock
        ;;
      *)
        mcp_call "$t" k8s_upgrade
        ;;
    esac
  done
  printf '\n'
  ok '升级完成。'
}

driver_add_mcp() {
  [[ $# -ge 1 ]] || die '请指定要添加的 MCP 模块名，例如：./deploy/install.sh add grafana'
  require_tools kubectl helm openssl envsubst base64
  select_context "${EXPECTED_CONTEXT:-}"
  _k8s_init_env

  state_load || die "未找到 $AIRLOCK_NAMESPACE/$STATE_CM，请先使用 deploy/install.sh install 完成部署。"
  PROFILE=$STATE_PROFILE
  STORAGE=$STATE_STORAGE
  RUNNER_ENABLED=$STATE_RUNNER_ENABLED
  SINGLE_NODE=$STATE_SINGLE_NODE
  MCP_GATEWAY_HOST=${STATE_MCP_GATEWAY_HOST:-$MCP_GATEWAY_HOST}
  local prev_gateway_enabled=${STATE_GATEWAY_ENABLED:-false}

  mcp_parse_csv "$STATE_MCPS"
  local -a current_mcps=(${SELECTED_MCPS[@]+"${SELECTED_MCPS[@]}"})
  local -a added_mcps=()

  local arg norm m exists
  for arg in "$@"; do
    norm=$(mcp_normalize_name "$arg")
    mcp_is_registered "$norm" || die "未知的 MCP 模块：$arg"
    exists=false
    for m in ${current_mcps[@]+"${current_mcps[@]}"}; do
      [[ $m == "$norm" ]] && { exists=true; break; }
    done
    if [[ $exists == false ]]; then
      current_mcps+=("$norm")
      added_mcps+=("$norm")
    fi
  done

  if [[ ${#added_mcps[@]} -eq 0 ]]; then
    info '指定的 MCP 模块均已启用，无需重复添加。'
    return 0
  fi

  GATEWAY_ENABLED=true
  _k8s_preflight_files "${added_mcps[@]}"

  for m in "${added_mcps[@]}"; do
    mcp_call "$m" prompt
  done

  work_dir=$(mktemp -d)
  trap 'rm -rf "${work_dir:-}"' EXIT

  if [[ $prev_gateway_enabled != true ]]; then
    install_gateway
  fi
  for m in "${added_mcps[@]}"; do
    mcp_call "$m" k8s_install
  done

  _k8s_sync_airlock_runtime "${current_mcps[@]}"
  printf '\n'
  ok "已启用 MCP：${current_mcps[*]}"
}

driver_remove_mcp() {
  [[ $# -ge 1 ]] || die '请指定要移除的 MCP 模块名，例如：./deploy/install.sh remove grafana'
  require_tools kubectl helm openssl envsubst base64
  select_context "${EXPECTED_CONTEXT:-}"
  _k8s_init_env

  state_load || die "未找到 $AIRLOCK_NAMESPACE/$STATE_CM。"
  PROFILE=$STATE_PROFILE
  STORAGE=$STATE_STORAGE
  RUNNER_ENABLED=$STATE_RUNNER_ENABLED
  SINGLE_NODE=$STATE_SINGLE_NODE
  MCP_GATEWAY_HOST=${STATE_MCP_GATEWAY_HOST:-$MCP_GATEWAY_HOST}

  local arg norm m drop
  for arg in "$@"; do
    norm=$(mcp_normalize_name "$arg")
    mcp_is_registered "$norm" || die "未知的 MCP 模块：$arg"
  done

  mcp_parse_csv "$STATE_MCPS"
  local -a current_mcps=(${SELECTED_MCPS[@]+"${SELECTED_MCPS[@]}"})
  local -a next_mcps=() removed=()

  for m in ${current_mcps[@]+"${current_mcps[@]}"}; do
    drop=false
    for arg in "$@"; do
      norm=$(mcp_normalize_name "$arg")
      [[ $m == "$norm" ]] && { drop=true; break; }
    done
    if [[ $drop == true ]]; then
      removed+=("$m")
    else
      next_mcps+=("$m")
    fi
  done

  if [[ ${#removed[@]} -eq 0 ]]; then
    info '指定的 MCP 模块均未启用，无需移除。'
    return 0
  fi

  for m in "${removed[@]}"; do
    mcp_call "$m" k8s_uninstall
  done

  if [[ ${#next_mcps[@]} -gt 0 ]]; then
    GATEWAY_ENABLED=true
  else
    GATEWAY_ENABLED=false
    if [[ ${STATE_GATEWAY_ENABLED:-false} == true ]]; then
      uninstall_gateway
    fi
  fi

  work_dir=$(mktemp -d)
  trap 'rm -rf "${work_dir:-}"' EXIT
  _k8s_sync_airlock_runtime ${next_mcps[@]+"${next_mcps[@]}"}
  printf '\n'
  ok "已移除 MCP：${removed[*]}"
}

_k8s_remove_local_certs() {
  local dir=$1
  [[ -d $dir ]] || return 0
  rm -f -- "$dir"/{ca,database-ca,gateway-ca}.crt \
    "$dir"/{mcp-ca,client-ca}.{crt,key,srl} \
    "$dir"/{mcp-gateway,airlock-client,data-postgresql,data-redis}.{crt,key,csr}
  if [[ -d $dir/airlock-host && ! -L $dir/airlock-host ]]; then
    rm -f -- "$dir"/airlock-host/{ca.crt,tls.crt,tls.key}
  fi
}

driver_uninstall() {
  require_tools kubectl helm
  select_context "${EXPECTED_CONTEXT:-}"

  local cert_dir=${CERT_DIR:-$DEFAULT_CERT_DIR}
  local ns=${AIRLOCK_NAMESPACE:-airlock}
  if ! confirm_yes "确认删除集群 $EXPECTED_CONTEXT 中 $ns、mcp-system、mcp-gateway、envoy-gateway-system 命名空间及其全部资源（含内置数据库 PVC），并删除 $cert_dir 中的本地证书？"; then
    echo '已取消卸载。'
    return 0
  fi

  uninstall_release "${AIRLOCK_RELEASE:-airlock}" "$ns"
  local m
  for m in "${MCP_REGISTERED[@]}"; do
    mcp_call "$m" k8s_uninstall || true
  done
  uninstall_gateway
  kubectl delete namespace "$ns" mcp-system mcp-gateway envoy-gateway-system \
    --ignore-not-found --wait=true --timeout=5m
  _k8s_remove_local_certs "$cert_dir"
  printf '\n'
  ok '卸载完成。'
}
