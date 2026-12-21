#!/usr/bin/env bash
# Adds a release's DEB packages to the APT repository served at
# packages.osctrl.net/osctrld (see .github/workflows/release.yml):
#
#   apt.sh DEB_DIR WEB_DIR TAG
#
# WEB_DIR is the web/ folder of jmpsec/packages.osctrl.net; this writes only
# under WEB_DIR/osctrld, so osctrl's own repositories are left alone. Packages
# stay assets of the GitHub release TAG: the index lists them as pool/TAG/FILE
# and Cloudflare redirects packages.osctrl.net/osctrld/pool/* to
# github.com/jmpsec/osctrld/releases/download/*. Packages already in the index
# are skipped, so a rerun only re-signs it.
#
# Signs with gpg's default key. Needs apt-ftparchive (apt-utils) and gpg.
set -euo pipefail

deb_dir=$1
repo=$2/osctrld
tag=$3
url=https://packages.osctrl.net/osctrld
dists=$repo/dists/stable

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$dists/main/binary-amd64" "$dists/main/binary-arm64"
touch "$dists/main/binary-amd64/Packages" "$dists/main/binary-arm64/Packages"

for deb in "$deb_dir"/*.deb; do
    path=pool/$tag/$(basename "$deb")
    if grep -qxF "Filename: $path" "$dists"/main/binary-*/Packages; then
        echo "already published: $path"
        continue
    fi
    mkdir -p "$stage/pool/$tag"
    ln -s "$(realpath "$deb")" "$stage/$path"
    echo "new: $path"
done

# No Packages.gz: Cloudflare caches .gz files, which could pair a stale index
# with a new InRelease.
if [ -d "$stage/pool" ]; then
    for arch in amd64 arm64; do
        (cd "$stage" && apt-ftparchive -a "$arch" packages pool) >>"$dists/main/binary-$arch/Packages"
    done
fi

rm -f "$dists/Release" "$dists/InRelease" "$dists/Release.gpg"
release=$(mktemp)
(cd "$dists" && apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=osctrld \
    -o APT::FTPArchive::Release::Label=osctrld \
    -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
    -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Description="osctrld packages" \
    release .) >"$release"
mv "$release" "$dists/Release"
chmod 644 "$dists/Release"
gpg --batch --yes --clearsign -o "$dists/InRelease" "$dists/Release"
gpg --batch --yes --armor --detach-sign -o "$dists/Release.gpg" "$dists/Release"

gpg --batch --export >"$repo/osctrld.gpg"
cat >"$repo/osctrld.sources" <<EOT
Types: deb
URIs: $url
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/osctrld.gpg
EOT
fingerprint=$(gpg --batch --with-colons --fingerprint | awk -F: '/^fpr/ {print $10; exit}')
cat >"$repo/index.html" <<EOT
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>osctrld packages</title></head>
<body>
<h1>osctrld packages</h1>
<h2>Debian 12+ and Ubuntu 22.04+, amd64 and arm64</h2>
<pre>
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL -o /etc/apt/keyrings/osctrld.gpg $url/osctrld.gpg
sudo curl -fsSL -o /etc/apt/sources.list.d/osctrld.sources $url/osctrld.sources
sudo apt-get update
sudo apt-get install osctrld
</pre>
<p>Signing key fingerprint: <code>$fingerprint</code></p>
<p>RHEL, Rocky Linux, AlmaLinux 8+ and Fedora: see <a href="rpm/">rpm/</a>. Arch Linux: see <a href="arch/">arch/</a>.</p>
<p>See <a href="https://github.com/jmpsec/osctrld">github.com/jmpsec/osctrld</a>.</p>
</body>
</html>
EOT
