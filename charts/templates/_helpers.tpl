{{- define "airlock.name" -}}{{ .Chart.Name }}{{- end -}}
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
{{- define "airlock.postgresql.host" -}}{{ include "airlock.postgresql.fullname" . }}.{{ .Release.Namespace }}.svc.cluster.local{{- end -}}
{{- define "airlock.redis.host" -}}{{ include "airlock.redis.fullname" . }}.{{ .Release.Namespace }}.svc.cluster.local{{- end -}}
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
{{- else -}}
{{ randAlphaNum 32 | b64enc }}
{{- end -}}
{{- end -}}
