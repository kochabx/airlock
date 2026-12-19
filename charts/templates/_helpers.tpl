{{- define "airlock.name" -}}{{ .Chart.Name }}{{- end -}}
{{- define "airlock.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag }}
{{- end -}}
{{- end -}}
{{- define "airlock.labels" -}}
app.kubernetes.io/name: {{ include "airlock.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}
{{- define "airlock.selector" -}}
app.kubernetes.io/name: {{ include "airlock.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- /* Built-in data stores (postgresql.enabled / redis.enabled). */ -}}
{{- define "airlock.postgresql.fullname" -}}{{ .Release.Name }}-postgresql{{- end -}}
{{- define "airlock.redis.fullname" -}}{{ .Release.Name }}-redis{{- end -}}
{{- define "airlock.postgresql.host" -}}{{ include "airlock.postgresql.fullname" . }}.{{ .Release.Namespace }}.svc.{{ .Values.clusterDomain }}{{- end -}}
{{- define "airlock.redis.host" -}}{{ include "airlock.redis.fullname" . }}.{{ .Release.Namespace }}.svc.{{ .Values.clusterDomain }}{{- end -}}
{{- define "airlock.postgresql.secret" -}}{{ .Values.postgresql.existingSecret | default (include "airlock.postgresql.fullname" .) }}{{- end -}}
{{- define "airlock.redis.secret" -}}{{ .Values.redis.existingSecret | default (include "airlock.redis.fullname" .) }}{{- end -}}
{{- define "airlock.postgresql.tlsSecret" -}}{{ .Values.postgresql.tlsSecret | default (printf "%s-tls" (include "airlock.postgresql.fullname" .)) }}{{- end -}}
{{- define "airlock.redis.tlsSecret" -}}{{ .Values.redis.tlsSecret | default (printf "%s-tls" (include "airlock.redis.fullname" .)) }}{{- end -}}
{{- define "airlock.postgresql.selector" -}}
app.kubernetes.io/name: postgresql
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: airlock
{{- end -}}
{{- define "airlock.redis.selector" -}}
app.kubernetes.io/name: redis
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: airlock
{{- end -}}
{{- /* A generated password survives upgrades: reuse the live Secret's value. */ -}}
{{- define "airlock.generatedPassword" -}}
{{- $live := lookup "v1" "Secret" .ns .name -}}
{{- if and $live (hasKey $live.data "password") -}}
{{ index $live.data "password" }}
{{- else if and (hasKey . "isUpgrade") .isUpgrade -}}
{{- fail (printf "secret %s/%s not found during upgrade; set existingSecret to avoid overwriting generated credentials in GitOps" .ns .name) -}}
{{- else -}}
{{ randAlphaNum 32 | b64enc }}
{{- end -}}
{{- end -}}
{{- define "airlock.serviceAccountName" -}}{{ .Values.serviceAccount.name | default .Release.Name }}{{- end -}}
{{- define "airlock.keysSecret" -}}{{ .Values.standalone.keysSecret | default (printf "%s-keys" .Release.Name) }}{{- end -}}
{{- define "airlock.runnerSecret" -}}{{ .Values.runner.existingSecret | default (printf "%s-runner-auth" .Release.Name) }}{{- end -}}
{{- define "airlock.dataClaim" -}}{{ .Values.standalone.persistence.existingClaim | default (printf "%s-data" .Release.Name) }}{{- end -}}
{{- /* "true" or "" (templates return strings). */ -}}
{{- define "airlock.standalone" -}}{{ if eq .Values.profile "standalone" }}true{{ end }}{{- end -}}
{{- define "airlock.replicated" -}}
{{- if and (ne .Values.profile "standalone") (or .Values.autoscaling.enabled (gt (int .Values.replicaCount) 1)) }}true{{ end -}}
{{- end -}}
{{- define "airlock.mtls" -}}
{{- $m := toString .Values.mtls.enabled -}}
{{- if or (eq $m "true") (and (eq $m "auto") (eq .Values.profile "ha")) }}true{{ end -}}
{{- end -}}
{{- /* airlock.yaml: config.airlock.yaml, or the profile's built-in file
     wired to the built-in data stores when they are enabled. */ -}}
{{- define "airlock.mainConfig" -}}
{{- $body := index .Values.config "airlock.yaml" | default "" -}}
{{- if not (trim $body) -}}
{{- $body = .Files.Get (printf "files/airlock-%s.yaml" .Values.profile) -}}
{{- if and (eq .Values.profile "ha") (or .Values.postgresql.enabled .Values.redis.enabled) -}}
{{- $cfg := fromYaml $body -}}
{{- if .Values.postgresql.enabled -}}
{{- $_ := set $cfg.storage.postgres "password" "${AIRLOCK_POSTGRES_PASSWORD}" -}}
{{- end -}}
{{- if .Values.redis.enabled -}}
{{- $_ := set $cfg.storage.redis "address" (printf "%s:6379" (include "airlock.redis.host" .)) -}}
{{- end -}}
{{- $body = toYaml $cfg -}}
{{- end -}}
{{- end -}}
{{- $body -}}
{{- end -}}
{{- /* Extract the port from a configured host:port, including bracketed IPv6. */ -}}
{{- define "airlock.listenerPort" -}}
{{- $port := regexFind ":[0-9]+$" .address | trimPrefix ":" | atoi -}}
{{- if or (lt $port 1) (gt $port 65535) -}}
{{- fail (printf "config.airlock.yaml: %s must end in a port between 1 and 65535" .key) -}}
{{- end -}}
{{- $port -}}
{{- end -}}
{{- /* Refuses values that would start a broken or unsafe gateway. Every
     message names config.airlock.yaml or the value to change. */ -}}
{{- define "airlock.validate" -}}
{{- if not (has .Values.profile (list "ha" "standalone")) }}
{{- fail (printf "profile must be ha or standalone, got %q" .Values.profile) }}
{{- end }}
{{- $cfg := fromYaml (include "airlock.mainConfig" .) }}
{{- if hasKey $cfg "Error" }}
{{- fail (printf "invalid config.airlock.yaml: %s" (get $cfg "Error")) }}
{{- end }}
{{- $storage := dig "storage" (dict) $cfg }}
{{- $hasPostgres := hasKey $storage "postgres" }}
{{- $isMemory := eq (dig "memory" false $storage | toString) "true" }}
{{- if include "airlock.standalone" . }}
{{- if .Values.autoscaling.enabled }}
{{- fail "profile standalone runs one replica (replicaCount is ignored): set autoscaling.enabled: false, or use profile ha" }}
{{- end }}
{{- if or .Values.postgresql.enabled .Values.redis.enabled }}
{{- fail "profile standalone keeps state in SQLite: turn off postgresql.enabled and redis.enabled, or use profile ha" }}
{{- end }}
{{- if or $hasPostgres $isMemory }}
{{- fail "profile standalone needs SQLite storage (no storage.postgres or storage.memory) with storage.path under /var/lib/airlock in config.airlock.yaml" }}
{{- end }}
{{- end }}
{{- if and (include "airlock.replicated" .) (or (not $hasPostgres) $isMemory) }}
{{- fail "more than one replica (replicaCount > 1 or autoscaling.enabled) needs storage.postgres + storage.redis in config.airlock.yaml: local storage keeps users, plans and tool reviews per pod" }}
{{- end }}
{{- if .Values.postgresql.enabled }}
{{- if or (not $hasPostgres) (ne (dig "storage" "postgres" "dsn" "" $cfg | toString) "${AIRLOCK_PLANS_DSN}") (ne (dig "storage" "postgres" "password" "" $cfg | toString) "${AIRLOCK_POSTGRES_PASSWORD}") }}
{{- fail "postgresql.enabled: set storage.postgres.dsn: \"${AIRLOCK_PLANS_DSN}\" and storage.postgres.password: \"${AIRLOCK_POSTGRES_PASSWORD}\" in config.airlock.yaml; the chart injects both" }}
{{- end }}
{{- end }}
{{- if .Values.redis.enabled }}
{{- $want := printf "%s:6379" (include "airlock.redis.host" .) }}
{{- $redisTLS := dig "storage" "redis" "tls" nil $cfg }}
{{- if or (ne (dig "storage" "redis" "address" "" $cfg | toString) $want) (ne (dig "storage" "redis" "password" "" $cfg | toString) "${AIRLOCK_REDIS_PASSWORD}") (not (kindIs "map" $redisTLS)) }}
{{- fail (printf "redis.enabled: set storage.redis to address: %s, password: \"${AIRLOCK_REDIS_PASSWORD}\", tls: {} in config.airlock.yaml (caFile defaults to tls.caFile)" $want) }}
{{- end }}
{{- end }}
{{- end -}}

{{- define "airlock.controlPlanePort" -}}
8181
{{- end -}}

{{- define "airlock.runnerPort" -}}
8443
{{- end -}}

{{- define "airlock.configDir" -}}
/etc/airlock
{{- end -}}

{{- define "airlock.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "airlock.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop:
    - ALL
{{- end -}}
