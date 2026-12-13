{{/* SPDX-License-Identifier: Apache-2.0 */}}

{{- define "stashyard.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "stashyard.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "stashyard.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "stashyard.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "stashyard.selectorLabels" -}}
app.kubernetes.io/name: {{ include "stashyard.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* The Stashyard pods (not the bundled PostgreSQL or Azurite). */}}
{{- define "stashyard.serverSelectorLabels" -}}
{{ include "stashyard.selectorLabels" . }}
app.kubernetes.io/component: server
{{- end -}}

{{- define "stashyard.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "stashyard.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* The secret holding Stashyard's secrets: the chart's own, or secrets.existingSecret. */}}
{{- define "stashyard.secretName" -}}
{{- default (include "stashyard.fullname" .) .Values.secrets.existingSecret -}}
{{- end -}}

{{/* A value kept across upgrades: given, else already in the release's secret, else generated. */}}
{{- define "stashyard.keep" -}}
{{- $given := index . 0 -}}{{- $secret := index . 1 -}}{{- $key := index . 2 -}}{{- $gen := index . 3 -}}
{{- if $given -}}
{{- $given | b64enc -}}
{{- else if and $secret (index $secret.data $key) -}}
{{- index $secret.data $key -}}
{{- else -}}
{{- $gen | b64enc -}}
{{- end -}}
{{- end -}}

{{- define "stashyard.postgresName" -}}
{{- printf "%s-postgresql" (include "stashyard.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "stashyard.azuriteName" -}}
{{- printf "%s-azurite" (include "stashyard.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "stashyard.minioName" -}}
{{- printf "%s-minio" (include "stashyard.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
