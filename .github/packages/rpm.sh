#!/usr/bin/env bash
# Adds a release's RPM packages to the dnf repository served at
# packages.osctrl.net/osctrld/rpm (see .github/workflows/release.yml):
#
#   rpm.sh RPM_DIR WEB_DIR TAG
#
# WEB_DIR is the web/ folder of jmpsec/packages.osctrl.net. Only the signed
# metadata goes there, in osctrld/rpm/repodata. Packages stay assets of the
# GitHub release TAG, listed as packages.osctrl.net/osctrld/pool/TAG/FILE,
# redirected to the release like the APT ones. Earlier releases are kept
# from the old metadata; a rerun only re-signs.
#
# Every package must already be signed with this key (GoReleaser signs them).
# Signs with gpg's default key. Needs createrepo_c, rpmkeys and gpg: run it on
# Fedora.
set -euo pipefail

rpm_dir=$(realpath "$1")
repo=$2/osctrld/rpm
tag=$3
url=https://packages.osctrl.net/osctrld

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$repo" "$stage/pool/$tag"
gpg --batch --armor --export >"$repo/osctrld.asc"

# Refuse unsigned packages, or ones signed with another key: dnf would reject them.
rpmkeys --dbpath "$stage/rpmdb" --import "$repo/osctrld.asc"
for rpm in "$rpm_dir"/*.rpm; do
    grep -q ' signatures OK$' <<<"$(rpmkeys --dbpath "$stage/rpmdb" -K "$rpm")" || {
        echo "not signed with the repository key: $rpm" >&2
        exit 1
    }
    ln -s "$rpm" "$stage/pool/$tag/"
done

# Every package in the current metadata, plus this release.
if [ -f "$repo/repodata/repomd.xml" ]; then
    cp -R "$repo/repodata" "$stage/"
    zcat "$repo"/repodata/*-primary.xml.gz | grep -o ' href="[^"]*"' | cut -d'"' -f2
fi >"$stage/list"
(cd "$stage" && ls pool/"$tag"/*.rpm) >>"$stage/list"
sort -u -o "$stage/list" "$stage/list"
# gzip, not zstd: EL8's dnf cannot read zstd metadata.
createrepo_c --quiet --update --skip-stat --no-database --general-compress-type=gz \
    --baseurl "$url/" --pkglist "$stage/list" "$stage"
gpg --batch --yes --armor --detach-sign -o "$stage/repodata/repomd.xml.asc" "$stage/repodata/repomd.xml"
rm -rf "$repo/repodata"
cp -R "$stage/repodata" "$repo/"

cat >"$repo/osctrld.repo" <<EOT
[osctrld]
name=osctrld
baseurl=$url/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$url/rpm/osctrld.asc
EOT
fingerprint=$(gpg --batch --with-colons --fingerprint | awk -F: '/^fpr/ {print $10; exit}')
cat >"$repo/index.html" <<EOT
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>osctrld packages for RHEL and Fedora</title></head>
<body>
<h1>osctrld dnf repository</h1>
<p>RHEL, Rocky Linux and AlmaLinux 8 and later, and Fedora, x86_64 and aarch64.</p>
<pre>
sudo curl -fsSL -o /etc/yum.repos.d/osctrld.repo $url/rpm/osctrld.repo
sudo dnf install osctrld
</pre>
<p>Signing key fingerprint: <code>$fingerprint</code></p>
</body>
</html>
EOT
