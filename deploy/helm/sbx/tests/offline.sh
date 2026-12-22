#!/usr/bin/env bash
# Bash builtins and local Helm only. No plugins, cluster lookup or live credentials.
set -euo pipefail
cd "${BASH_SOURCE[0]%/*}/.."
export KUBECONFIG=/dev/null HELM_NO_PLUGINS=1
example=examples/workbench.yaml
digest=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
namespace=sbx-control
render() {
    helm template lab . --namespace "$namespace" -f "$example" "$@"
}
fail() {
    printf 'FAIL %s\n' "$*" >&2
    exit 1
}
contains() {
    [[ $1 == *"$2"* ]] || fail "missing $2"
}
count() {
    local text=$1 token=$2 expected=$3 n=0
    while [[ $text == *"$token"* ]]; do
        text=${text#*"$token"}
        n=$((n + 1))
    done
    [[ $n == "$expected" ]] || fail "expected $expected occurrences of $token, got $n"
}
negative=0
reject() {
    if render "$@" >/dev/null 2>&1; then fail "accepted $*"; fi
    negative=$((negative + 1))
}

helm lint --strict .
helm lint --strict . --namespace "$namespace" -f "$example"
disabled=$(helm template lab .)
[[ -z $disabled ]] || fail "default chart created resources"
disabled=$(render --set enabled=false)
[[ -z $disabled ]] || fail "disabled chart created resources"
if helm template lab . -n "$namespace" --set enabled=true >/dev/null 2>&1; then
    fail "enabled chart accepted missing inputs"
fi

all=$(render)
count "$all" $'\nkind: ' 6
for kind in Deployment ServiceAccount Service PodDisruptionBudget; do
    count "$all" "kind: $kind"$'\n' 1
done
count "$all" 'kind: NetworkPolicy' 2
count "$all" 'namespace: "sbx-control"' 6
count "$all" 'automountServiceAccountToken: false' 2
contains "$all" 'minAvailable: 1'
for forbidden in hostNetwork hostPath hostPID hostIPC serviceAccountToken: externalIPs \
    nodePort: imagePullSecrets: 'kind: Secret' 'kind: Role' 'kind: ClusterRole' 'kind: Ingress'; do
    count "$all" "$forbidden" 0
done

deploy=$(render -s templates/deployment.yaml)
for token in 'replicas: 2' 'maxUnavailable: 1' 'maxSurge: 0' 'maxSkew: 1' 'minDomains: 2' \
    'topologyKey: kubernetes.io/hostname' 'whenUnsatisfiable: DoNotSchedule' \
    'serviceAccountName: "lab"' 'enableServiceLinks: false' 'terminationGracePeriodSeconds: 60' 'runAsNonRoot: true' \
    'runAsUser: 65532' 'runAsGroup: 65532' 'fsGroup: 65532' 'type: RuntimeDefault' \
    'medium: Memory' 'sizeLimit: 8Mi' 'secretName: "sbx-control-input"' 'optional: false' \
    'defaultMode: 0440' 'path: /healthz' 'path: /readyz' 'containerPort: 8443' 'containerPort: 8081'; do
    count "$deploy" "$token" 1
done
for token in "image: \"localhost/sbx/cluster:p2@sha256:$digest\"" 'imagePullPolicy: IfNotPresent' \
    'command: ["/bin/sbx-cluster"]' 'allowPrivilegeEscalation: false' 'privileged: false' \
    'readOnlyRootFilesystem: true' 'drop: ["ALL"]' 'cpu: 25m' 'cpu: 500m' 'memory: 48Mi' \
    'memory: 192Mi' 'port: 8081' 'scheme: HTTP'; do
    count "$deploy" "$token" 2
done
init=${deploy#*initContainers:}
init=${init%%containers:*}
main=${deploy#*containers:}
count "$init" 'mountPath:' 1
contains "$init" 'args: ["init-runtime"]'
contains "$init" $'- name: runtime\n              mountPath: /scratch'
count "$init" 'input' 0
count "$main" 'mountPath:' 2
contains "$main" $'- name: runtime\n              mountPath: /run/sbx\n              subPath: private'
contains "$main" $'- name: input\n              mountPath: /run/sbx-input\n              readOnly: true'
count "$main" '- key:' 6
for key in server.der server-key.der client-ca.der client.der broker-key known_hosts; do
    contains "$main" "- key: $key"$'\n'"                path: $key"
done
count "$main" '- name: SBX_' 4
contains "$main" $'SBX_PUBLIC_HOST\n              value: "localhost:8443"'
contains "$main" $'SBX_KUBE_PROFILES\n              value: /run/sbx/profiles.json'
contains "$main" $'SBX_BROKER_IP\n              value: "10.73.0.1"'
contains "$main" $'SBX_CLUSTER_NAME\n              value: "workbench"'
count "$deploy" 'oauth.json' 0
oauth=$(render -s templates/deployment.yaml --set oauthEnabled=true)
projection=$'\n              - key: oauth.json\n                path: oauth.json'
contains "$oauth" "$projection"
[[ ${oauth/"$projection"/} == "$deploy" ]] || fail "OAuth changed more than the Secret projection"
for flag in '' '--skip-schema-validation'; do
    reject $flag --set-string oauthEnabled=true
    reject $flag --set oauthEnabled=null
    reject $flag --set oauthEnabled=true,oauth.issuer=untrusted
done

svc=$(render -s templates/service.yaml)
contains "$svc" 'type: ClusterIP'
count "$svc" 'port: ' 1
contains "$svc" $'port: 8443\n      targetPort: 8443\n      protocol: TCP'
count "$svc" 8081 0
policy=$(render -s templates/networkpolicy.yaml --set-string operatorCIDR=192.0.2.0/24,brokerIP=10.73.0.2)
count "$policy" 'policyTypes: [Ingress, Egress]' 2
contains "$policy" $'ingress: []\n  egress: []'
count "$policy" 'ipBlock:' 2
count "$policy" 'port: ' 2
contains "$policy" $'ingress:\n    - from:\n        - ipBlock:\n            cidr: "192.0.2.0/24"\n      ports:\n        - protocol: TCP\n          port: 8443'
contains "$policy" $'egress:\n    - to:\n        - ipBlock:\n            cidr: "10.73.0.2/32"\n      ports:\n        - protocol: TCP\n          port: 22'
contains "$(render --set-string operatorCIDR=192.0.2.3)" 'cidr: "192.0.2.3/32"'
render --skip-schema-validation --set-string "image=registry.example.org:5000/sbx/control@sha256:$digest" >/dev/null
render --is-upgrade --set-string "image=localhost/sbx/cluster@sha256:$digest" >/dev/null
for broker in 172.16.0.1 172.31.255.254 192.168.1.1; do
    render --set-string "brokerIP=$broker" >/dev/null
done

for key in image existingSecret publicHost brokerIP clusterName operatorCIDR; do
    reject --set "$key=null"
done
for option in 'enabled=true' 'service.type=NodePort' 'ingress.enabled=true' 'imagePullPolicy=Always' \
    'extraEnv[0].value=x' 'replicas=1' 'podSpec.hostNetwork=true' 'secretData=raw' \
    'image=localhost/sbx/cluster:latest' 'image=localhost/sbx/cluster@sha256:bad' \
    "image=https://registry.example.org/sbx/cluster@sha256:$digest" \
    "image=localhost:65536/sbx/cluster@sha256:$digest" \
    "image=localhost/sbx/cluster@sha256:${digest}f" 'existingSecret=../other' \
    'clusterName=bad name' 'publicHost=https://localhost' 'publicHost=evil.example/path' \
    'publicHost=localhost:65536' 'brokerIP=127.0.0.1' 'brokerIP=169.254.169.254' \
    'publicHost=999.0.0.1:8443' 'brokerIP=172.15.1.5' 'brokerIP=172.32.1.5' 'brokerIP=192.0.2.1' \
    'brokerIP=10.0.0.256' 'brokerIP=10.0.0.2:22' 'brokerIP=10.0.0.0/24' 'brokerIP=broker' \
    'operatorCIDR=0.0.0.0/0' 'operatorCIDR=10.0.0.0/0' 'operatorCIDR=10.73.0.1/24' \
    'operatorCIDR=10.0.0.0/33' 'operatorCIDR=010.0.0.1' 'operatorCIDR=::/0'; do
    reject --set-string "$option"
    reject --skip-schema-validation --set-string "$option"
done
for namespace in default kube-system kubevirt sbx-p1-0123456789abcdef0123456789abcdef; do
    reject
done
printf 'PASS control chart, disabled and active renders, %d rejection cases\n' "$negative"
