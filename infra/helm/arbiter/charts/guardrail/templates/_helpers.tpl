{{/* Common naming and label helpers for the guardrail subchart. */}}

{{- define "guardrail.fullname" -}}
{{ .Release.Name }}-guardrail
{{- end -}}

{{- define "guardrail.labels" -}}
app.kubernetes.io/name: guardrail
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: arbiter
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "guardrail.selectorLabels" -}}
app.kubernetes.io/name: guardrail
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "guardrail.image" -}}
{{ .Values.global.image.registry }}/{{ .Values.image.repository }}:{{ .Values.global.image.tag | default "latest" }}
{{- end -}}
