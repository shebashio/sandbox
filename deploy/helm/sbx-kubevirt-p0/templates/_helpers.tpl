{{/* Fail on missing, extra or non-boolean gates even without schema validation. */}}
{{- define "sbx.p0.validate" -}}
{{- $gates := list "dedicatedHardwareKvm" "admissionEnforced" "launcherIsolatedAndTokenless" "privateSegmentsVerified" "gatewayPeersReserved" "bootImageVerified" -}}
{{- if ne (len .Values.gates) (len $gates) -}}
  {{- fail "supply exactly the six lab gates" -}}
{{- end -}}
{{- range $gate := $gates -}}
  {{- if not (deepEqual (index $.Values.gates $gate) true) -}}
    {{- fail (printf "operator must acknowledge gates.%s" $gate) -}}
  {{- end -}}
{{- end -}}
{{- $lab := required "supply lab" .Values.lab -}}
{{- if or (ne $lab.vmNamespace .Release.Namespace) (eq $lab.vmNamespace $lab.gatewayNamespace) -}}
  {{- fail "use the declared VM namespace for the release and a separate gateway namespace" -}}
{{- end -}}
{{- range $ns := list $lab.vmNamespace $lab.gatewayNamespace -}}
  {{- if or (eq $ns "default") (hasPrefix "kube-" $ns) -}}
    {{- fail "use dedicated lab namespaces" -}}
  {{- end -}}
{{- end -}}
{{- range $name := list $lab.vmNamespace $lab.gatewayNamespace $lab.a.network $lab.b.network $lab.a.gateway $lab.b.gateway -}}
  {{- if not (mustRegexMatch "^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $name) -}}
    {{- fail "use a single DNS label for each namespace, network and gateway" -}}
  {{- end -}}
{{- end -}}
{{- if eq $lab.a.network $lab.b.network -}}
  {{- fail "each VM requires a distinct private network" -}}
{{- end -}}
{{- if eq $lab.a.gateway $lab.b.gateway -}}
  {{- fail "each VM requires a distinct gateway peer" -}}
{{- end -}}
{{- if not (has $lab.architecture (list "amd64" "arm64")) -}}
  {{- fail "select amd64 or arm64" -}}
{{- end -}}
{{- if not (mustRegexMatch "^sha256:[0-9a-f]{64}$" $lab.evidenceDigest) -}}
  {{- fail "supply the preflight evidence digest" -}}
{{- end -}}
{{- if or (gt (len $lab.containerDisk) 255) (not (mustRegexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}(/[a-z0-9]+([._-][a-z0-9]+)*)+@sha256:[0-9a-f]{64}$" $lab.containerDisk)) -}}
  {{- fail "supply a fully qualified containerDisk pinned by SHA256 with no tag or credentials" -}}
{{- end -}}
{{- end -}}
