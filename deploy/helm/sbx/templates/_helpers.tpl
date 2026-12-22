{{- define "sbx.selector" -}}
app.kubernetes.io/name: sbx
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/component: control
{{- end -}}

{{- define "sbx.metadata" -}}
name: {{ .Release.Name | quote }}
namespace: {{ .Release.Namespace | quote }}
labels:
  {{- include "sbx.selector" . | nindent 2 }}
  app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
  helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{- define "sbx.container" -}}
image: {{ .Values.image | quote }}
imagePullPolicy: IfNotPresent
command: ["/bin/sbx-cluster"]
securityContext:
  privileged: false
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
resources:
  requests:
    cpu: 25m
    memory: 48Mi
  limits:
    cpu: 500m
    memory: 192Mi
{{- end -}}

{{- define "sbx.operatorCIDR" -}}
{{- if contains "/" .Values.operatorCIDR -}}
{{- .Values.operatorCIDR -}}
{{- else -}}
{{- printf "%s/32" .Values.operatorCIDR -}}
{{- end -}}
{{- end -}}

{{/* Keep critical boundaries closed even with --skip-schema-validation. */}}
{{- define "sbx.validate" -}}
{{- $inputs := list "image" "existingSecret" "publicHost" "brokerIP" "clusterName" "operatorCIDR" -}}
{{- range $key, $value := .Values -}}
  {{- if and (ne $key "enabled") (ne $key "oauthEnabled") (not (has $key $inputs)) -}}
    {{- fail (printf "unknown setting %s" $key) -}}
  {{- end -}}
{{- end -}}
{{- if not (kindIs "bool" .Values.enabled) -}}
  {{- fail "enabled must be a boolean" -}}
{{- end -}}
{{- if not (kindIs "bool" .Values.oauthEnabled) -}}
  {{- fail "oauthEnabled must be a boolean" -}}
{{- end -}}
{{- if .Values.enabled -}}
  {{- if or (not (mustRegexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" .Release.Namespace)) (eq .Release.Namespace "default") (eq .Release.Namespace "kubevirt") (hasPrefix "kube-" .Release.Namespace) (mustRegexMatch "^sbx-p1-[0-9a-f]{32}$" .Release.Namespace) -}}
    {{- fail "supply a dedicated control namespace" -}}
  {{- end -}}
  {{- if not (mustRegexMatch "^[a-z]([a-z0-9-]*[a-z0-9])?$" .Release.Name) -}}
    {{- fail "release name must be a valid Service name" -}}
  {{- end -}}
  {{- range $key := $inputs -}}
    {{- $value := index $.Values $key -}}
    {{- if or (not (kindIs "string" $value)) (empty $value) -}}
      {{- fail (printf "supply %s as a nonempty string" $key) -}}
    {{- end -}}
  {{- end -}}
  {{- $label := "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?" -}}
  {{- $dns := printf "%s([.]%s)*" $label $label -}}
  {{- $registry := printf "(localhost|%s[.]%s)(:[1-9][0-9]{0,4})?" $label $dns -}}
  {{- $image := printf "^%s(/[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*)+(:[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127})?@sha256:[a-f0-9]{64}$" $registry -}}
  {{- if or (gt (len .Values.image) 255) (not (mustRegexMatch $image .Values.image)) -}}
    {{- fail "supply a qualified image pinned by SHA-256" -}}
  {{- end -}}
  {{- if or (gt (len .Values.existingSecret) 253) (not (mustRegexMatch (printf "^%s$" $dns) .Values.existingSecret)) -}}
    {{- fail "invalid existingSecret name" -}}
  {{- end -}}
  {{- if or (gt (len (first (splitList ":" .Values.publicHost))) 253) (not (mustRegexMatch (printf "^%s(:[1-9][0-9]{0,4})?$" $dns) .Values.publicHost)) -}}
    {{- fail "supply a public host with optional port, without a URL scheme or path" -}}
  {{- end -}}
  {{- range $host := list .Values.publicHost (first (splitList "/" .Values.image)) -}}
    {{- if and (contains ":" $host) (gt (atoi (last (splitList ":" $host))) 65535) -}}
      {{- fail "invalid port" -}}
    {{- end -}}
  {{- end -}}
  {{- if not (mustRegexMatch "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$" .Values.clusterName) -}}
    {{- fail "invalid clusterName" -}}
  {{- end -}}
  {{- $ip := "([1-9][0-9]?|1[0-9]{2}|2[01][0-9]|22[0-3])([.](25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}" -}}
  {{- if or (not (mustRegexMatch (printf "^%s$" $ip) .Values.brokerIP)) (not (mustRegexMatch "^(10[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|192[.]168[.])" .Values.brokerIP)) -}}
    {{- fail "supply a bare private broker node IPv4 address" -}}
  {{- end -}}
  {{- $public := first (splitList ":" .Values.publicHost) -}}
  {{- if and (mustRegexMatch "(^|[.])[0-9]+$" $public) (not (mustRegexMatch (printf "^%s$" $ip) $public)) -}}
    {{- fail "invalid public host address" -}}
  {{- end -}}
  {{- $cidr := include "sbx.operatorCIDR" . -}}
  {{- if not (mustRegexMatch (printf "^%s/([1-9]|[12][0-9]|3[0-2])$" $ip) $cidr) -}}
    {{- fail "supply an operator IPv4 address or CIDR with a nonzero prefix" -}}
  {{- end -}}
  {{/* Reject non-canonical CIDRs instead of silently broadening the source. */}}
  {{- $parts := splitList "/" $cidr -}}
  {{- $address := 0 -}}
  {{- range $octet := splitList "." (first $parts) -}}
    {{- $address = add (mul $address 256) (atoi $octet) -}}
  {{- end -}}
  {{- $block := 1 -}}
  {{- range until (int (sub 32 (atoi (last $parts)))) -}}
    {{- $block = mul $block 2 -}}
  {{- end -}}
  {{- if ne (mod $address $block) 0 -}}
    {{- fail "operatorCIDR has nonzero host bits" -}}
  {{- end -}}
{{- end -}}
{{- end -}}
