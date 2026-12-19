#!/usr/bin/env bash
# Write the apt index of one release next to its .debs: Packages(.gz), Release and InRelease, signed
# with the key in $GNUPGHOME. apt reads them from https://github.com/OWNER/REPO/releases/latest/download/
# (a flat repository, apt/README.md); each Filename points at the .deb in its own release,
# ../../download/TAG/FILE, which GitHub resolves, so a .deb URL stays valid after newer releases.
#   ci/apt-index.sh DIR TAG
set -Eeuo pipefail
trap 'echo "apt-index: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
dir=${1:?DIR} tag=${2:?TAG}
cd "$dir"
compgen -G "*.deb" > /dev/null || { echo "apt-index: no .deb in $dir" >&2; exit 1; }
dpkg-scanpackages --multiversion . /dev/null 2> /dev/null |
  sed "s|^Filename: \./\(.*\)$|Filename: ../../download/$tag/\1|" > Packages
grep -q "^Filename: \.\./\.\./download/$tag/" Packages || { echo "apt-index: Filename rewrite failed" >&2; exit 1; }
gzip -9nk Packages
apt-ftparchive \
  -o APT::FTPArchive::Release::Origin=unambient -o APT::FTPArchive::Release::Label=unambient \
  -o APT::FTPArchive::Release::Suite=stable -o APT::FTPArchive::Release::Codename=resolute \
  -o APT::FTPArchive::Release::Architectures="all amd64 arm64" \
  -o APT::FTPArchive::Release::Description="unambient, from GitHub release $tag" \
  release . > Release.new
mv Release.new Release
gpg --batch --yes --digest-algo SHA512 --clearsign -o InRelease Release
gpg --batch --yes --digest-algo SHA512 --armor --detach-sign -o Release.gpg Release
