#!/usr/bin/env bash
# Installs SHE BASH Sandbox @VERSION@ (linux-@ARCH@) from this tarball.
#
#   ./install.sh                       into ~/.local, no sudo needed
#   PREFIX=/opt/sbx sudo -E ./install.sh   anywhere else
#
# Copies bin/, libexec/sbx/, share/sbx/, share/doc/sbx/ and
# lib/systemd/user/sbxd.service into PREFIX, and (when run as a normal user)
# writes the sbxd user unit into ~/.config/systemd/user/. It never uses sudo
# itself, never changes group memberships and never starts services; it says
# what is left to do.
set -euo pipefail

version="@VERSION@"
arch="@ARCH@"
here="$(cd "$(dirname "$0")" && pwd)"
prefix="${PREFIX:-${HOME}/.local}"

die() { echo "install.sh: $*" >&2; exit 1; }

[[ "$(uname -s)" == Linux ]] || die "this tarball is for Linux"
[[ "$(uname -m)" == "${arch}" ]] || die "this tarball is for ${arch}; this host is $(uname -m)"
[[ "${prefix}" == /* ]] || die "PREFIX must be an absolute path (got ${prefix})"
# The prefix ends up in the unit's ExecStart, which splits on whitespace.
[[ "${prefix}" =~ ^[A-Za-z0-9._/+@-]+$ ]] || die "PREFIX may contain only letters, digits and . _ / + @ - (got ${prefix})"

# Install through a new name and a rename: a running sbxd or a VM's
# cloud-hypervisor keeps its own file, and a symlink is replaced, not followed.
put() {
  local mode="$1" src="$2" dir="$3" name
  name="$(basename "${src}")"
  install -m "${mode}" "${src}" "${dir}/.${name}.new"
  mv -f "${dir}/.${name}.new" "${dir}/${name}"
}

echo "==> installing sbx ${version} into ${prefix}"
# A per-user install shares this directory with the daemon socket and state.
# Create it privately before install -d creates its parents with mode 755.
if [[ "${prefix}/share/sbx" == "${XDG_DATA_HOME:-${HOME}/.local/share}/sbx" ]]; then
  [[ ! -L "${prefix}/share/sbx" ]] || die "refusing a symlink for the daemon data directory"
  install -d -m 700 "${prefix}/share/sbx"
fi
install -d -m 755 "${prefix}/bin" "${prefix}/libexec/sbx" "${prefix}/share/sbx/guest" \
  "${prefix}/share/sbx/apparmor" "${prefix}/share/doc/sbx" "${prefix}/lib/systemd/user"
for f in sbx sbxd git-remote-sbx; do put 755 "${here}/bin/${f}" "${prefix}/bin"; done
for f in cloud-hypervisor virtiofsd; do put 755 "${here}/libexec/sbx/${f}" "${prefix}/libexec/sbx"; done
for f in "${here}"/share/sbx/guest/*; do
  case "$(basename "${f}")" in
    sbx-init) put 755 "${f}" "${prefix}/share/sbx/guest" ;;
    *) put 644 "${f}" "${prefix}/share/sbx/guest" ;;
  esac
done
put 644 "${here}/share/sbx/apparmor/shebash-sbx-virtiofsd" "${prefix}/share/sbx/apparmor"
cp -R "${here}/share/doc/sbx/." "${prefix}/share/doc/sbx/"

# put_unit DIR: the unit with ExecStart in PREFIX, as DIR/sbxd.service.
put_unit() {
  sed "s|^ExecStart=.*|ExecStart=${prefix}/bin/sbxd|" "${here}/lib/systemd/user/sbxd.service" \
    > "$1/.sbxd.service.new"
  chmod 644 "$1/.sbxd.service.new"
  mv -f "$1/.sbxd.service.new" "$1/sbxd.service"
}
put_unit "${prefix}/lib/systemd/user"

user="${USER:-$(id -un)}"
if [[ "$(id -u)" -ne 0 ]]; then
  units="${XDG_CONFIG_HOME:-${HOME}/.config}/systemd/user"
  install -d -m 755 "${units}"
  put_unit "${units}"
  echo "==> wrote ${units}/sbxd.service"
  systemctl --user daemon-reload 2>/dev/null || true
else
  # Not root's ~/.config: every user runs their own sbxd. systemd looks for
  # user units in /usr/local/lib/systemd/user and /usr/lib/systemd/user.
  user="${SUDO_USER:-root}"
  case "${prefix}" in
    /usr | /usr/local) ;;
    *) echo "note: systemd does not look in ${prefix}/lib/systemd/user; copy sbxd.service from there" \
         "into /etc/systemd/user/ (all users) or ~/.config/systemd/user/ (one user)" ;;
  esac
fi

echo
problems=0
if [[ ! -e /dev/kvm ]]; then
  echo "! /dev/kvm does not exist, so sandboxes cannot start on this host."
  echo "  Enable virtualization in the firmware, or nested virtualization on a cloud VM."
  problems=1
elif [[ "${user}" != root ]]; then
  if [[ "$(id -u)" -eq 0 ]] && command -v runuser >/dev/null; then
    access() { runuser -u "${user}" -- test -r /dev/kvm -a -w /dev/kvm; }
  elif [[ "$(id -u)" -eq 0 ]]; then
    # No runuser: membership of the device's group, or world read-write.
    access() {
      [[ "$(stat -c %a /dev/kvm)" == *[67] ]] && return 0
      [[ " $(id -nG "${user}") " == *" $(stat -c %G /dev/kvm) "* ]]
    }
  else
    access() { [[ -r /dev/kvm && -w /dev/kvm ]]; }
  fi
  if ! access 2>/dev/null; then
    group="$(stat -c %G /dev/kvm 2>/dev/null || echo kvm)"
    echo "! ${user} cannot open /dev/kvm. Add ${user} to the ${group} group, then log out and back in:"
    echo "  sudo usermod -aG ${group} ${user}"
    problems=1
  fi
fi
if [[ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" == 1 ]]; then
  profile=/etc/apparmor.d/shebash-sbx-virtiofsd
  if [[ ! -f "${profile}" ]] || ! grep -qF "${prefix}/libexec/sbx/virtiofsd" "${profile}"; then
    echo "! AppArmor restricts user namespaces here, which virtiofsd needs. Allow it with:"
    echo "  sed 's|/usr/libexec/sbx/virtiofsd|${prefix}/libexec/sbx/virtiofsd|' \\"
    echo "    ${prefix}/share/sbx/apparmor/shebash-sbx-virtiofsd | sudo tee ${profile} >/dev/null"
    echo "  sudo apparmor_parser -r ${profile}"
    problems=1
  fi
fi
case ":${PATH}:" in
  *":${prefix}/bin:"*) ;;
  *) echo "! ${prefix}/bin is not on PATH; add it in your shell profile." ;;
esac
[[ "${problems}" -eq 0 ]] || echo

echo "Next steps:"
echo "  systemctl --user enable --now sbxd"
echo "  sbx --local doctor"
echo "On a headless host, keep sbxd running after you log out: loginctl enable-linger ${user}"
