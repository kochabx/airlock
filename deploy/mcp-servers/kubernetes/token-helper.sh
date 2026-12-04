#!/bin/sh
# Credential helper for airlock `secrets.exec`: mints a short-lived token for
# one of the two MCP ServiceAccounts with the TokenRequest API and prints
#   {"value": "<token>", "expires": "<RFC3339>"}
# Run it with the airlock-token-issuer identity, which may create tokens for
# k8s-ro and k8s-rw only. Usage: token-helper.sh k8s-ro|k8s-rw [duration]
set -eu
account="$1"
duration="${2:-10m}"
case "$account" in
  k8s-ro|k8s-rw) ;;
  *) echo "unknown service account: $account" >&2; exit 2 ;;
esac
token="$(kubectl create token "$account" --namespace mcp-system --duration "$duration")"
seconds="$(echo "$duration" | sed -E 's/^([0-9]+)m$/\1*60/; s/^([0-9]+)s$/\1/; s/^([0-9]+)h$/\1*3600/' | bc)"
expires="$(date -u -d "+${seconds} seconds" +%Y-%m-%dT%H:%M:%SZ)"
printf '{"value":"%s","expires":"%s"}\n' "$token" "$expires"
