#!/bin/sh
# Minimal environment: no HOME or KUBECONFIG is inherited by secrets.exec.
# Fixed kubeconfig uses the projected, automatically rotated issuer token.
set -eu
account="${1:?service account required}"
duration="${2:-10m}"
case "$account" in k8s-ro|k8s-rw) ;; *) echo 'unknown service account' >&2; exit 2 ;; esac
case "$duration" in 10m) seconds=600 ;; 5m) seconds=300 ;; *) echo 'use 5m or 10m' >&2; exit 2 ;; esac
printf '{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"audiences":[],"expirationSeconds":%s}}' "$seconds" |
  kubectl --kubeconfig=/etc/airlock/issuer-kubeconfig.yaml --request-timeout=10s \
    create --raw "/api/v1/namespaces/mcp-system/serviceaccounts/$account/token" -f - |
  jq -e '{value: .status.token, expires: .status.expirationTimestamp} | select(.value != null and .expires != null)'
