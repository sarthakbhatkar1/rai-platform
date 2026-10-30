{{/* Common naming and label helpers for the gateway subchart. */}}

{{- define "gateway.name" -}}
gateway
{{- end -}}

{{- define "gateway.fullname" -}}
{{ .Release.Name }}-gateway
{{- end -}}

{{- define "gateway.labels" -}}
app.kubernetes.io/name: gateway
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: arbiter
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "gateway.selectorLabels" -}}
app.kubernetes.io/name: gateway
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "gateway.image" -}}
{{ .Values.global.image.registry }}/{{ .Values.image.repository }}:{{ .Values.global.image.tag | default "latest" }}
{{- end -}}
