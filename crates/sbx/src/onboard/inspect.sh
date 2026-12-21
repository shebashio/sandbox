# Sent as data to a fixed sh -s command over a host-key-pinned SSH session.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin
export PATH LC_ALL=C
os=$(uname -s)
arch=$(uname -m)
kernel=$(uname -r)
virt=no
service=no
daemon=missing
case "$os" in
    Linux)
        data=${XDG_DATA_HOME:-"$HOME/.local/share"}
        if [ -c /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; then virt=yes; fi
        if [ "$(id -u)" != 0 ] && systemctl --user show --property=Version >/dev/null 2>&1; then
            service=yes
            if systemctl --user cat sbxd.service >/dev/null 2>&1; then daemon=stopped; fi
        fi
        ;;
    Darwin)
        data="$HOME/Library/Application Support"
        if [ "$arch" = arm64 ] && [ "$(sysctl -n kern.hv_support 2>/dev/null)" = 1 ]; then virt=yes; fi
        if [ "$(id -u)" != 0 ] && launchctl print "gui/$(id -u)" >/dev/null 2>&1; then service=yes; fi
        for label in io.shebash.sbxd homebrew.mxcl.sbx sh.brew.sbx; do
            if [ -f "$HOME/Library/LaunchAgents/$label.plist" ]; then daemon=stopped; fi
        done
        ;;
    *) exit 20 ;;
esac
socket="${SBX_HOME:-$data/sbx}/sbxd.sock"
if [ -S "$socket" ] && { [ "$os" != Linux ] || grep -Fq " $socket" /proc/net/unix; }; then
    daemon=running
elif [ -x "$HOME/.local/bin/sbxd" ] || command -v sbxd >/dev/null 2>&1; then
    daemon=stopped
fi
printf '%s\n' "$os" "$arch" "$kernel" "$virt" "$daemon" "$service" "$socket"
