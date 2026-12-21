#!/usr/bin/env bash
# Builds the signed pacman repository [osctrld] served at
# packages.osctrl.net/osctrld/arch/$arch from a release's Arch Linux packages
# (see .github/workflows/release.yml):
#
#   pacman.sh PKG_DIR WEB_DIR
#
# WEB_DIR is the web/ folder of jmpsec/packages.osctrl.net. The signed
# database and each package's .sig go under WEB_DIR/osctrld/arch, rebuilt
# from this release alone: a pacman repository offers one version. Packages
# stay release assets: Cloudflare redirects
# packages.osctrl.net/osctrld/arch/*/*.pkg.tar.zst to
# github.com/jmpsec/osctrld/releases/latest/download/*.
#
# Signs with gpg's default key. Needs repo-add and gpg: run it on Arch Linux.
set -euo pipefail

pkg_dir=$(realpath "$1")
repo=$2/osctrld/arch
url=https://packages.osctrl.net/osctrld/arch

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

# GoReleaser names them NAME_VERSION_linux_GOARCH.
for pair in x86_64:amd64 aarch64:arm64; do
    arch=${pair%:*}
    goarch=${pair#*:}
    mkdir -p "$stage/$arch"
    for pkg in "$pkg_dir"/*_linux_"$goarch".pkg.tar.zst; do
        ln -s "$pkg" "$stage/$arch/"
        gpg --batch --yes --detach-sign -o "$stage/$arch/$(basename "$pkg").sig" "$pkg"
    done
    repo-add --quiet --sign "$stage/$arch/osctrld.db.tar.gz" "$stage/$arch"/*.pkg.tar.zst
    # repo-add makes osctrld.db a symlink; serve plain files.
    rm -rf "${repo:?}/$arch"
    mkdir -p "$repo/$arch"
    for f in osctrld.db osctrld.db.sig osctrld.files osctrld.files.sig; do
        cp -L "$stage/$arch/$f" "$repo/$arch/$f"
    done
    cp "$stage/$arch"/*.pkg.tar.zst.sig "$repo/$arch/"
done

gpg --batch --armor --export >"$repo/osctrld.asc"
fingerprint=$(gpg --batch --with-colons --fingerprint | awk -F: '/^fpr/ {print $10; exit}')
cat >"$repo/index.html" <<EOT
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>osctrld packages for Arch Linux</title></head>
<body>
<h1>osctrld pacman repository</h1>
<p>Arch Linux, x86_64 and aarch64. The latest release only; <code>pacman -Syu</code> keeps it current.</p>
<pre>
curl -fsSL -o /tmp/osctrld.asc $url/osctrld.asc
sudo pacman-key --add /tmp/osctrld.asc
sudo pacman-key --lsign-key $fingerprint
printf '[osctrld]\nSigLevel = Required\nServer = $url/\$arch\n' | sudo tee -a /etc/pacman.conf
sudo pacman -Syu osctrld
</pre>
<p>Signing key fingerprint: <code>$fingerprint</code></p>
</body>
</html>
EOT
