#!/usr/bin/env bash
# Builds, scans and publishes a sandbox template from templates/<name>/apko.yaml.
#
#   template.sh lock    <name>           refresh templates/<name>/apko.lock.json
#   template.sh scan    <name>           build every arch from the lockfile and
#                                        fail on an unwaived High/Critical finding
#   template.sh publish <name> <tag>     scan, push the multi-arch index by tag,
#                                        check the pushed images are the scanned
#                                        ones, and print `digest=<sha256:...>`
#   template.sh sign    <name> <digest>  cosign keyless sign (CI only)
#   template.sh promote <name> <digest>  tag <digest> as `latest`
#
# Tools run from container images pinned by digest, and each image's cosign
# signature is checked against its publisher's release workflow before use.
# Needs only docker and jq.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
registry="${SBX_TEMPLATE_REGISTRY:-ghcr.io/shebashio/sandbox}"
out="${root}/target/templates"

# cosign v3.1.6, apko v1.5.17, crane (Chainguard builds, 2026-12-15); Trivy 0.77.0.
COSIGN=cgr.dev/chainguard/cosign@sha256:793090d1faa795ad4947f7a40898f0e6b901551cc55b27051bcf8845a4f88987
APKO=cgr.dev/chainguard/apko@sha256:f7532b86bc24b12a7b4111486d3587ddfcaf39ba1d1563cc30ba320171cfa185
CRANE=cgr.dev/chainguard/crane@sha256:76979879177e130da8675d2f854d7be9a28a51557cb574035fa8a69c2b02a62c
TRIVY=ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36

GITHUB_ISSUER=https://token.actions.githubusercontent.com
CHAINGUARD_SIGNER=https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main
TRIVY_SIGNER=https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.77.0

die() { echo "template.sh: $*" >&2; exit 1; }

# Registry credentials for push and sign, from the caller's docker login.
docker_config="${DOCKER_CONFIG:-${HOME}/.docker}"

run() {
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "${root}:/work" -w /work "$@"
}

run_auth() {
  run -e DOCKER_CONFIG=/docker -v "${docker_config}:/docker:ro" "$@"
}

verify_tools() {
  local image signer
  for pair in "${APKO} ${CHAINGUARD_SIGNER}" "${CRANE} ${CHAINGUARD_SIGNER}" "${TRIVY} ${TRIVY_SIGNER}"; do
    read -r image signer <<<"${pair}"
    run "${COSIGN}" verify "${image}" \
      --certificate-oidc-issuer "${GITHUB_ISSUER}" \
      --certificate-identity "${signer}" >/dev/null \
      || die "tool image ${image} is not signed by ${signer}"
  done
  echo "tool images verified"
}

config() {
  local name="$1"
  [[ "${name}" =~ ^[a-z][a-z0-9-]*$ ]] || die "bad template name '${name}'"
  local cfg="templates/${name}/apko.yaml"
  [[ -f "${root}/${cfg}" ]] || die "no ${cfg}"
  echo "${cfg}"
}

# The `archs:` list of an apko config.
arches() {
  awk '/^archs:/ {on=1; next} on && /^  - / {print $2; next} on {exit}' "${root}/$1"
}

lock() {
  local cfg
  cfg="$(config "$1")"
  verify_tools
  run "${APKO}" lock "${cfg}"
}

# Builds one single-arch image per arch and scans it. Leaves
# target/templates/<name>-<arch>.manifest holding each image's manifest digest.
scan() {
  local name="$1" cfg arch tar ignore=()
  cfg="$(config "${name}")"
  [[ -f "${root}/templates/${name}/apko.lock.json" ]] || die "no lockfile; run '$0 lock ${name}'"
  verify_tools
  mkdir -p "${out}" "${out}/trivy-cache"
  [[ -f "${root}/templates/${name}/.trivyignore" ]] \
    && ignore=(--ignorefile "templates/${name}/.trivyignore")
  for arch in $(arches "${cfg}"); do
    tar="target/templates/${name}-${arch}.tar"
    run "${APKO}" build "${cfg}" "${registry}/${name}:scan" "${tar}" \
      --arch "${arch}" --lockfile "templates/${name}/apko.lock.json" --sbom=false
    tar -xOf "${root}/${tar}" index.json | jq -er '.manifests[0].digest' \
      >"${out}/${name}-${arch}.manifest"
    run -e TRIVY_CACHE_DIR=/work/target/templates/trivy-cache "${TRIVY}" image \
      --input "${tar}" --severity HIGH,CRITICAL --exit-code 1 --no-progress ${ignore[@]+"${ignore[@]}"} \
      || die "${name} (${arch}) has unwaived High/Critical findings"
    echo "${name} ${arch} $(cat "${out}/${name}-${arch}.manifest") scanned clean"
  done
}

publish() {
  local name="$1" tag="$2" cfg ref digest arch want got
  [[ "${tag}" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]] || die "bad tag '${tag}'"
  [[ "${tag}" != latest ]] || die "publish by an immutable tag; 'latest' is set by promote"
  scan "${name}"
  cfg="$(config "${name}")"
  ref="${registry}/${name}"
  mkdir -p "${out}/${name}-sbom"
  digest="$(run_auth "${APKO}" publish "${cfg}" "${ref}:${tag}" \
    --lockfile "templates/${name}/apko.lock.json" \
    --sbom-path "target/templates/${name}-sbom" | tail -n1)"
  digest="${digest##*@}"
  [[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || die "apko publish printed no digest"
  # apko builds are reproducible from the lockfile, so the pushed per-arch
  # images must be byte-for-byte the ones that were scanned.
  for arch in $(arches "${cfg}"); do
    want="$(cat "${out}/${name}-${arch}.manifest")"
    got="$(run_auth "${CRANE}" manifest "${ref}@${digest}" \
      | jq -er --arg a "$(oci_arch "${arch}")" \
        '.manifests[] | select(.platform.architecture == $a) | .digest')"
    [[ "${got}" == "${want}" ]] \
      || die "${arch}: pushed ${got} is not the scanned ${want}"
    echo "${arch}_digest=${got}"
  done
  echo "digest=${digest}"
}

oci_arch() {
  case "$1" in
    aarch64) echo arm64 ;;
    x86_64) echo amd64 ;;
    *) die "unknown arch $1" ;;
  esac
}

pinned() {
  [[ "$2" =~ ^sha256:[0-9a-f]{64}$ ]] || die "bad digest '$2'"
  config "$1" >/dev/null
  echo "${registry}/$1@$2"
}

sign() {
  local image
  image="$(pinned "$@")"
  [[ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ]] || die "keyless signing runs in GitHub Actions only"
  run_auth -e ACTIONS_ID_TOKEN_REQUEST_URL -e ACTIONS_ID_TOKEN_REQUEST_TOKEN \
    "${COSIGN}" sign --yes --recursive "${image}"
}

promote() {
  local image
  image="$(pinned "$@")"
  run_auth "${CRANE}" tag "${image}" latest
}

cmd="${1:-}"
shift || true
case "${cmd}" in
  lock | scan) [[ $# -eq 1 ]] || die "usage: $0 ${cmd} <name>"; "${cmd}" "$1" ;;
  publish) [[ $# -eq 2 ]] || die "usage: $0 publish <name> <tag>"; publish "$1" "$2" ;;
  sign | promote) [[ $# -eq 2 ]] || die "usage: $0 ${cmd} <name> <digest>"; "${cmd}" "$1" "$2" ;;
  *) die "usage: $0 lock|scan|publish|sign|promote ..." ;;
esac
