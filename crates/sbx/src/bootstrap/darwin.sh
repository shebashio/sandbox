#!/bin/bash
# Embedded in a single-quoted bash -c argument. Data arrives only over stdin.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C COPYFILE_DISABLE=1
unset TAR_OPTIONS BASH_ENV CDPATH PERL5OPT PERL5LIB
read -r action arch package digest
[[ $arch == arm64 && $(uname -sm) == "Darwin arm64" && $(sysctl -n kern.hv_support) == 1 ]] || exit 20
version=$(sw_vers -productVersion) || exit 20
major=${version%%.*}
[[ $major =~ ^[0-9]+$ && $major -ge 14 ]] || exit 20
[[ $EUID != 0 && $HOME == /* && -O $HOME ]] || exit 21
domain=gui/$EUID
launchctl print "$domain" >/dev/null || exit 21

data="$HOME/Library/Application Support"
agents="$HOME/Library/LaunchAgents"
prefix="$data/io.shebash.sbxd"
socket="${SBX_HOME:-$data/sbx}/sbxd.sock"
labels=(io.shebash.sbxd homebrew.mxcl.sbx sh.brew.sbx)

# Inspect loaded jobs before plists. A stale install request must never
# boot out a job or overwrite a plist, even if the socket is not ready yet.
existing() {
    local label job plist loaded=""
    [[ ! -S $socket ]] || exit 0
    for label in "${labels[@]}"; do
        if job=$(launchctl print "$domain/$label" 2>/dev/null); then
            if grep -Eq "^[[:space:]]*(state = running|pid = [1-9])" <<< "$job"; then
                exit 0
            fi
            [[ -z $loaded ]] || exit 12
            loaded=$label
        fi
    done
    if [[ -n $loaded ]]; then
        [[ $action == start ]] || exit 12
        launchctl kickstart "$domain/$loaded" || exit 22
        exit 0
    fi
    for label in "${labels[@]}"; do
        plist="$agents/$label.plist"
        [[ -e $plist || -L $plist ]] || continue
        [[ $action == start ]] || exit 12
        [[ -f $plist && -O $plist && ! -L $plist &&
            $(plutil -extract Label raw -o - "$plist") == "$label" ]] || exit 22
        launchctl bootstrap "$domain" "$plist" || exit 22
        launchctl kickstart "$domain/$label" || exit 22
        exit 0
    done
    [[ $action != start ]] || exit 22
}

if [[ $action == start ]]; then
    existing
fi
[[ $action == install && $package =~ ^sbx-[a-zA-Z0-9.+_-]+-darwin-arm64$ &&
    $digest =~ ^[a-f0-9]{64}$ && $socket == "$data/sbx/sbxd.sock" ]] || exit 20
[[ -d $data && -O $data && ! -L $data ]] || exit 24
stage=$(mktemp -d "$data/.sbx-install.XXXXXXXXXX") || exit 24
cleanup() {
    rm -rf -- "$stage"
}
trap cleanup EXIT
trap "exit 1" HUP INT TERM
cat > "$stage/bundle.tar.gz"
cd "$stage"
printf "%s  bundle.tar.gz\n" "$digest" | shasum -a 256 --check --status - || exit 11
existing

# scripts/package.sh archives bin and share directly, without a wrapper.
files=(bin/sbx bin/sbxd bin/git-remote-sbx share/sbx/guest/Image share/sbx/guest/builder.img share/sbx/guest/sbx-init)
tar -xzf bundle.tar.gz "${files[@]}" || exit 23
for file in "${files[@]}"; do
    [[ -f $file && -s $file && ! -L $file ]] || exit 23
done
codesign --verify --strict --all-architectures bin/sbx bin/sbxd bin/git-remote-sbx || exit 23
codesign -d --xml --entitlements - bin/sbxd > entitlements.plist || exit 23
[[ $(/usr/libexec/PlistBuddy -c "Print :com.apple.security.virtualization" entitlements.plist) == true ]] || exit 23
release=${package#sbx-}
[[ $(bin/sbx --version) == "sbx ${release%-darwin-arm64}" ]] || exit 23

# Reserve this prefix exclusively. Never merge into an existing installation.
launchctl print "$domain" >/dev/null || exit 21
existing
for file in "$HOME/.local/bin/sbxd" /usr/local/bin/sbxd /opt/homebrew/bin/sbxd /usr/bin/sbxd; do
    [[ ! -e $file && ! -L $file ]] || exit 12
done
mkdir -m 700 "$prefix" || exit 12
mv bin share "$prefix/" || exit 24
# The ordinary install path unloads any existing job. Render its exact
# definition and link it exclusively so a concurrent job cannot be replaced.
"$prefix/bin/sbx" --local daemon install --print > agent.plist || exit 24
mkdir -p "$agents" "$HOME/Library/Logs/sbx" || exit 24
plist="$agents/io.shebash.sbxd.plist"
ln agent.plist "$plist" || exit 12
launchctl bootstrap "$domain" "$plist" || exit 24
