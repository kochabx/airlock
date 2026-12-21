#!/usr/bin/env bash
# Cluster-persisted install state in airlock/airlock-install-state ConfigMap.

STATE_CM=airlock-install-state

state_save() {
  local ns=${AIRLOCK_NAMESPACE:-airlock}
  local mcps_csv=$1
  kubectl -n "$ns" create configmap "$STATE_CM" \
    --from-literal="PROFILE=${PROFILE}" \
    --from-literal="STORAGE=${STORAGE}" \
    --from-literal="MCPS=${mcps_csv}" \
    --from-literal="GATEWAY_ENABLED=${GATEWAY_ENABLED}" \
    --from-literal="RUNNER_ENABLED=${RUNNER_ENABLED}" \
    --from-literal="SINGLE_NODE=${SINGLE_NODE}" \
    --from-literal="MCP_GATEWAY_HOST=${MCP_GATEWAY_HOST}" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
}

state_load() {
  local ns=${AIRLOCK_NAMESPACE:-airlock}
  local exists
  exists=$(kubectl -n "$ns" get configmap "$STATE_CM" --ignore-not-found -o name)
  [[ -n $exists ]] || return 1

  STATE_PROFILE=$(kubectl -n "$ns" get configmap "$STATE_CM" -o jsonpath='{.data.PROFILE}' || true)
  STATE_STORAGE=$(kubectl -n "$ns" get configmap "$STATE_CM" -o jsonpath='{.data.STORAGE}' || true)
  STATE_MCPS=$(kubectl -n "$ns" get configmap "$STATE_CM" -o jsonpath='{.data.MCPS}' || true)
  STATE_GATEWAY_ENABLED=$(kubectl -n "$ns" get configmap "$STATE_CM" -o jsonpath='{.data.GATEWAY_ENABLED}' || true)
  STATE_RUNNER_ENABLED=$(kubectl -n "$ns" get configmap "$STATE_CM" -o jsonpath='{.data.RUNNER_ENABLED}' || true)
  STATE_SINGLE_NODE=$(kubectl -n "$ns" get configmap "$STATE_CM" -o jsonpath='{.data.SINGLE_NODE}' || true)
  STATE_MCP_GATEWAY_HOST=$(kubectl -n "$ns" get configmap "$STATE_CM" -o jsonpath='{.data.MCP_GATEWAY_HOST}' || true)
  return 0
}
