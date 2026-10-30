{{/* Common naming and label helpers for the management subchart. */}}

{{- define "management.fullname" -}}
{{ .Release.Name }}-management
{{- end -}}

{{- define "management.labels" -}}
app.kubernetes.io/name: management
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: arbiter
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "management.selectorLabels" -}}
app.kubernetes.io/name: management
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "management.image" -}}
{{ .Values.global.image.registry }}/{{ .Values.image.repository }}:{{ .Values.global.image.tag | default "latest" }}
{{- end -}}
