#!/usr/bin/env bash
# Put upstream's OpenBao .debs (amd64, arm64) of VERSION in DIR, unmodified, after checking them
# against upstream's checksums.txt and its signature by OpenBao's release key (fingerprint
# 66D15FDD87287219C8E15478D200CD702853E6D0, ci/openbao-gpg-pub-20240618.asc, the same key as on
# openbao.org and in the release). The release job adds them to unambient's apt repository.
#   ci/fetch-openbao.sh DIR VERSION
set -Eeuo pipefail
trap 'echo "fetch-openbao: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
dir=${1:?DIR} version=${2:?VERSION}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
base="https://github.com/openbao/openbao/releases/download/v${version}"
for f in checksums.txt checksums.txt.gpgsig "openbao_${version}_linux_amd64.deb" "openbao_${version}_linux_arm64.deb"; do
  curl -sSfL --proto '=https' -o "$work/$f" "$base/$f"
done
gpg --batch --quiet --dearmor < "$here/openbao-gpg-pub-20240618.asc" > "$work/openbao.gpg"
gpg --show-keys --with-colons "$work/openbao.gpg" | grep -q "^fpr:::::::::66D15FDD87287219C8E15478D200CD702853E6D0:" ||
  { echo "fetch-openbao: ci/openbao-gpg-pub-20240618.asc is not OpenBao's release key" >&2; exit 1; }
gpgv --keyring "$work/openbao.gpg" "$work/checksums.txt.gpgsig" "$work/checksums.txt"
(cd "$work" && grep -E " (openbao_${version}_linux_(amd64|arm64)\.deb)$" checksums.txt | sha256sum -c -)
[ "$(grep -c -E " openbao_${version}_linux_(amd64|arm64)\.deb$" "$work/checksums.txt")" -eq 2 ] ||
  { echo "fetch-openbao: checksums.txt does not list both .debs" >&2; exit 1; }
cp "$work/openbao_${version}_linux_amd64.deb" "$work/openbao_${version}_linux_arm64.deb" "$dir/"
