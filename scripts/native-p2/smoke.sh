#!/usr/bin/env bash
# Read-only checks on the dedicated two-node lab. Never use ambient kubeconfig.
set -euo pipefail
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
k() { k3s kubectl "$@"; }
[[ $EUID == 0 && $(hostname -s) == sbx-p0-1 && -n ${P0_UID:-} ]]
[[ $(k get ns kube-system -o jsonpath='{.metadata.uid}') == "$P0_UID" ]]
[[ $(k get ns sbx-control -o jsonpath='{.metadata.uid}') == "$(cat /opt/sbx-p2/namespace.uid)" ]]
cd /run/sbx-p2
svc=$(k -n sbx-control get svc sbx -o jsonpath='{.spec.clusterIP}')
[[ $svc == 10.43.* ]]
pods=$(k -n sbx-control get pods -l app.kubernetes.io/instance=sbx -o json | python3 -c '
import sys,json
pods=[p for p in json.load(sys.stdin)["items"] if not p["metadata"].get("deletionTimestamp")]
assert len(pods)==2 and {p["spec"]["nodeName"] for p in pods}=={"sbx-p0-1","sbx-p0-2"}
for p in pods:
    s=p["spec"]
    assert s["automountServiceAccountToken"] is False
    assert all("projected" not in v and "hostPath" not in v for v in s["volumes"])
    assert all(c["ready"] for c in p["status"]["containerStatuses"])
    assert all("@sha256:" in c["image"] for c in s["containers"]+s["initContainers"])
    print(p["status"]["podIP"])')
base=https://localhost:8443
url=$base/api/v1/kubernetes/workbench
dest=$svc
request() {
    curl -sS --noproxy '*' --interface 10.42.0.0 --connect-timeout 3 --max-time 15 \
        --connect-to "localhost:8443:$dest:8443" --cacert ca.pem "$@"
}
client() { request --key client.key --cert client.pem "$@"; }
deny() {
    local got
    got=$(client -o /dev/null -w '%{http_code}' "$@")
    echo "Denied with HTTP $got"
    [[ $got =~ ^(400|401|403|404|405|421)$ ]]
}
list=(-H "Content-Type: application/json" -d '{"action":"list"}' "$url")
origin=(-H "Origin: $base")
csrf=(-H "X-SBX-Request: 1")
for dest in "$svc" $pods; do
    [[ $dest == 10.4[23].* ]]
    client -f "$base/readyz" -o /dev/null
    client -f "$base/" | grep -E 'assets/index-.*\.js'
    client -f "${origin[@]}" "${csrf[@]}" "${list[@]}" | python3 -c '
import json,sys
resp=json.load(sys.stdin)
assert isinstance(resp["sandboxes"],list) and isinstance(resp["operations"],list)'
    echo "Authenticated inventory accessible at $dest"
done
dest=$svc
for role in anonymous other; do
    args=()
    if [[ $role == other ]]; then args=(--key other.key --cert other.pem); fi
    code=$(request "${args[@]}" -o /dev/null -w '%{http_code}' "$base/api/v1/me" 2>/dev/null) || {
        error=$?
        [[ $error == 35 || $error == 56 || $error == 52 || $error == 55 ]]
    }
    [[ $code == 000 || $code == 401 || $code == 403 ]]
    echo "Rejected $role client"
done
deny "${origin[@]}" "${list[@]}"
deny -H 'Origin: https://invalid.example' "${csrf[@]}" "${list[@]}"
deny -H 'Host: invalid.example' "$base/api/v1/me"
deny "${origin[@]}" "${csrf[@]}" -d '{}' "$base/api/v1/rpc/Sandboxes/List"
client -f "$base/readyz" -o /dev/null
