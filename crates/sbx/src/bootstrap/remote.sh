#!/usr/bin/env bash
# Embedded verbatim inside a single-quoted bash -c argument. All variable
# input, including the archive, arrives on stdin, never as shell source.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin LC_ALL=C
unset TAR_OPTIONS BASH_ENV CDPATH
read -r action arch package digest
[[ $EUID != 0 && $HOME == /* && $(uname -s) == Linux && $(uname -m) == "$arch" ]] || exit 10

cleanup() {
    rm -rf -- "$stage"
}
if [[ $action == install ]]; then
    [[ $package =~ ^sbx-[a-zA-Z0-9.+_-]+-linux-(x86_64|aarch64)$ &&
        $package == *-linux-"$arch" && $digest =~ ^[a-f0-9]{64}$ ]] || exit 10
    stage=$(mktemp -d /tmp/sbx-install.XXXXXXXXXX)
    trap cleanup EXIT
    trap "exit 1" HUP INT TERM
    cat > "$stage/bundle.tar.gz"
    cd "$stage"
    printf "%s  bundle.tar.gz\n" "$digest" | sha256sum --check --status - || exit 11
elif [[ $action != start ]]; then
    exit 10
fi

# Serialize installers without creating or truncating a lock file. Check
# again after upload in case another session started sbxd in the meantime.
exec 9<"$HOME"
flock -n 9 || exit 12
unit=sbxd.service
state=$(systemctl --user show "$unit" --property=ActiveState --value) || {
    # systemctl can return 4 for a unit that has never been installed.
    [[ $? == 4 && $action == install && $state == inactive ]] || exit 13
}
case "$state" in
    active|activating|reloading) exit 0 ;;
    inactive|failed) ;;
    *) exit 13 ;;
esac

# A daemon launched outside systemd may already own the API socket.
data=${XDG_DATA_HOME:-$HOME/.local/share}
state_dir=${SBX_HOME:-$data/sbx}
socket=$state_dir/sbxd.sock
if [[ -S $socket ]]; then
    grep -Fq -- " $socket" /proc/net/unix && exit 0
    [[ $? == 1 ]] || exit 13
fi
# Published 0.3.0 tarballs create ~/.local/share/sbx with mode 755.
# This also holds the socket, which sbxd requires to be private.
if [[ $state_dir == "$HOME/.local/share/sbx" ]]; then
    [[ ! -L $state_dir && ( ! -e $state_dir || ( -d $state_dir && -O $state_dir ) ) ]] || exit 15
    install -d -m 700 "$state_dir" || exit 15
fi
if [[ $action == start ]]; then
    systemctl --user start "$unit" || exit 14
    exit 0
fi

# Never turn a stale "missing" inspection into an upgrade or unit rewrite.
load=$(systemctl --user show "$unit" --property=LoadState --value) || [[ $? == 4 ]] || exit 13
[[ $load == not-found ]] || exit 12
export PREFIX="$HOME/.local"
[[ ${XDG_CONFIG_HOME:-$HOME/.config} == /* ]] || exit 15
for file in "$PREFIX/bin/sbxd" /usr/local/bin/sbxd /usr/bin/sbxd \
    "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/$unit" "$PREFIX/lib/systemd/user/$unit"; do
    [[ ! -e $file && ! -L $file ]] || exit 12
done
tar --no-same-owner --no-same-permissions -xzf bundle.tar.gz -- "$package" || exit 15
[[ -f $package/install.sh && ! -L $package && ! -L $package/install.sh ]] || exit 15
bash "$package/install.sh" || exit 15
systemctl --user daemon-reload || exit 13
systemctl --user enable --now "$unit" || exit 14
