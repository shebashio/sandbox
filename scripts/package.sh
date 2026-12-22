#!/usr/bin/env bash
# Builds the macOS release into target/dist:
#   sbx-<version>-darwin-arm64.tar.gz   bin/{sbx,sbxd,git-remote-sbx} + share/sbx/guest/ (Homebrew)
#   sbx-<version>-darwin-arm64.pkg      the same under /usr/local
#   sbx.rb                              the Homebrew formula for that tarball
#   SHA256SUMS
#
# Signing, from the environment (all optional; without them the binaries are
# signed ad hoc, which runs on this Mac only):
#   SBX_SIGN_IDENTITY       "Developer ID Application: …" for the binaries
#                           (hardened runtime, secure timestamp)
#   SBX_INSTALLER_IDENTITY  "Developer ID Installer: …" for the .pkg
#   SBX_NOTARY_PROFILE      notarytool keychain profile: notarize and staple
#                           the .pkg (needs SBX_INSTALLER_IDENTITY)
# Needs the guest (make guest) in GUEST_DIR (default target/guest).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "${root}"
version="${VERSION:-$(cargo metadata --no-deps --format-version 1 \
  | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "sbx"))')}"
guest="${GUEST_DIR:-${root}/target/guest}"
identity="${SBX_SIGN_IDENTITY:--}"
dist="${root}/target/dist"
stage="${dist}/stage"
name="sbx-${version}-darwin-arm64"

[[ "$(uname -sm)" == "Darwin arm64" ]] || { echo "package.sh runs on Apple Silicon macOS" >&2; exit 1; }
for f in Image builder.img sbx-init; do
  [[ -f "${guest}/${f}" ]] || { echo "missing ${guest}/${f}: run make guest" >&2; exit 1; }
done
if [[ -n "${SBX_NOTARY_PROFILE:-}" && -z "${SBX_INSTALLER_IDENTITY:-}" ]]; then
  echo "SBX_NOTARY_PROFILE needs SBX_INSTALLER_IDENTITY: Apple notarizes signed packages only" >&2
  exit 1
fi

echo "==> building ${name}"
# A package always carries the browser UI: no web/dist (make web) is an error.
SBX_WEB_REQUIRE_UI=1 cargo build --release --locked -p sbx -p sbxd

rm -rf "${dist}"
prefix="${stage}/usr/local"
install -d "${prefix}/bin" "${prefix}/share/sbx/guest"
install -m 755 target/release/sbx target/release/sbxd target/release/git-remote-sbx "${prefix}/bin/"
install -m 644 "${guest}/Image" "${guest}/builder.img" "${prefix}/share/sbx/guest/"
install -m 755 "${guest}/sbx-init" "${prefix}/share/sbx/guest/"

echo "==> signing (${identity})"
sign=(codesign --force --sign "${identity}")
if [[ "${identity}" != "-" ]]; then
  sign+=(--options runtime --timestamp)
fi
"${sign[@]}" "${prefix}/bin/sbx" "${prefix}/bin/git-remote-sbx"
"${sign[@]}" --entitlements crates/sbxd/sbxd.entitlements "${prefix}/bin/sbxd"
codesign --verify --strict "${prefix}/bin/sbx" "${prefix}/bin/sbxd" "${prefix}/bin/git-remote-sbx"
codesign -d --entitlements - "${prefix}/bin/sbxd" 2>/dev/null | grep -q com.apple.security.virtualization \
  || { echo "sbxd lacks the virtualization entitlement" >&2; exit 1; }
[[ "$("${prefix}/bin/sbx" --version)" == "sbx ${version}" ]] || { echo "sbx --version does not say ${version}" >&2; exit 1; }
# Check both command paths without consulting the packager's login or profiles.
env -u SBX_KUBE_PROFILES "${prefix}/bin/sbx" --local --home "${dist}/test-home" kube clusters --json \
  | python3 -c 'import json,sys; assert json.load(sys.stdin) == {"clusters": []}'
"${prefix}/bin/sbx" --local daemon install --print >/dev/null

echo "==> tarball"
# Without extended attributes or AppleDouble files; owner root in the archive.
COPYFILE_DISABLE=1 tar -C "${prefix}" --no-xattrs --uid 0 --gid 0 -czf "${dist}/${name}.tar.gz" bin share

echo "==> package"
pkgbuild --quiet --root "${stage}" --identifier io.shebash.sbx --version "${version}" \
  --install-location / "${dist}/sbx-component.pkg"
sed "s/@VERSION@/${version}/g" packaging/pkg/distribution.xml.in > "${dist}/distribution.xml"
product=(productbuild --quiet --distribution "${dist}/distribution.xml" --package-path "${dist}")
if [[ -n "${SBX_INSTALLER_IDENTITY:-}" ]]; then
  product+=(--sign "${SBX_INSTALLER_IDENTITY}" --timestamp)
fi
"${product[@]}" "${dist}/${name}.pkg"
rm "${dist}/sbx-component.pkg" "${dist}/distribution.xml"
# The payload is exactly the staged files. (pkgbuild stores extended
# attributes as AppleDouble `._*` entries, which Installer turns back into
# attributes; com.apple.provenance cannot be removed from a file.)
diff <(pkgutil --payload-files "${dist}/${name}.pkg" | sed 's|^\./||' | grep -E '^usr/local/(bin|share/sbx/guest)/' \
         | grep -v '/\._' | sort) \
     <(cd "${stage}" && find usr/local -type f | sort) >/dev/null \
  || { echo "package payload differs from the staged files" >&2; exit 1; }

if [[ -n "${SBX_NOTARY_PROFILE:-}" ]]; then
  echo "==> notarizing"
  xcrun notarytool submit "${dist}/${name}.pkg" --keychain-profile "${SBX_NOTARY_PROFILE}" --wait
  xcrun stapler staple "${dist}/${name}.pkg"
  xcrun stapler validate "${dist}/${name}.pkg"
fi

echo "==> formula"
sha="$(shasum -a 256 "${dist}/${name}.tar.gz" | awk '{print $1}')"
sed -e "s/@VERSION@/${version}/g" -e "s/@SHA256@/${sha}/g" packaging/homebrew/sbx.rb.in > "${dist}/sbx.rb"
ruby -c "${dist}/sbx.rb" >/dev/null

rm -rf "${stage}"
(cd "${dist}" && shasum -a 256 "${name}.tar.gz" "${name}.pkg" sbx.rb > SHA256SUMS)
echo "==> ${dist}"
ls -l "${dist}"
