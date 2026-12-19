#!/usr/bin/env bash
# In a fresh Ubuntu container: install unambient-archive-keyring, then apt update and apt install
# unambient from the repository it points at, and check apt got VERSION, signature checked.
#   docker run --rm -v "$PWD:/src:ro" -v "$PWD/dist:/out:ro" ubuntu:26.04 bash /src/ci/test-apt-repo.sh VERSION [URI]
# URI replaces the source's (a local server in a test). OpenBao comes from the repository too.
set -Eeuo pipefail
trap 'echo "test-apt-repo: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
want=${1:?VERSION} uri=${2:-}
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq /out/unambient-archive-keyring_*_all.deb > /dev/null
if [ -n "$uri" ]; then
  host=$(echo "$uri" | sed -E 's|^[a-z]+://([^/:]+).*|\1|')
  sed -i "s|^URIs: .*|URIs: $uri|" /etc/apt/sources.list.d/unambient.sources
  sed -i "s|^Pin: origin .*|Pin: origin $host|" /etc/apt/preferences.d/unambient.pref
fi
out=$(apt-get update 2>&1)
echo "$out" | grep -E "unambient|download|Err|W:" || true
if echo "$out" | grep -q -E "^(W|E):"; then echo "test-apt-repo: apt update warned or failed" >&2; exit 1; fi
got=$(apt-cache policy unambient | sed -n 's/^  Candidate: //p')
[ "$got" = "$want" ] || { echo "test-apt-repo: candidate $got, want $want" >&2; exit 1; }
apt-cache policy unambient | grep -q -E "^ +100 (https://github.com|${uri%/})" ||
  { apt-cache policy unambient; echo "test-apt-repo: not pinned at 100" >&2; exit 1; }
apt-cache policy openbao | grep -q -E "^ +100 (https://github.com|${uri%/})" ||
  { apt-cache policy openbao; echo "test-apt-repo: openbao is not offered by the repository" >&2; exit 1; }
apt-get install -y -qq unambient > /dev/null
dpkg-query -W -f '${Status}\n' openbao | grep -qx "install ok installed"
[ "$(dpkg-query -W -f '${Version}' unambient)" = "$want" ]
apt-config dump | grep -q 'Unattended-Upgrade::Origins-Pattern:: "origin=unambient"'
echo "PASS apt installed unambient $want from the signed repository"
