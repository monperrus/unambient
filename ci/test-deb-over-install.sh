#!/usr/bin/env bash
# In a fresh Ubuntu container: lay out what deploy/install.sh and deploy/adopt-openbao.sh leave (user
# unambient, a host-specific /etc/unambient/openbao.hcl, a unit in /etc/systemd/system), then install the
# .deb the way deploy/migrate-to-deb.sh does (dpkg -i --force-confold) and check the host's OpenBao
# configuration survives.
#   docker run --rm -v "$PWD:/src:ro" -v "$PWD/dist:/out:ro" -e OPENBAO_DEB=/out/openbao.deb ubuntu:26.04 bash /src/ci/test-deb-over-install.sh
set -Eeuo pipefail
trap 'echo "test-deb-over-install: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq "${OPENBAO_DEB:?}" python3-cryptography systemd libtss2-esys-3.0.2-0t64 libtss2-mu-4.0.1-0t64 \
  libtss2-rc0t64 libtss2-tcti-device0t64 > /dev/null
useradd --system --home-dir /var/lib/unambient --no-create-home --shell /usr/sbin/nologin unambient
install -d -m 0755 /etc/unambient
printf 'seal "static" {\n  current_key_id = "20261218-1"\n}\n' > /etc/unambient/openbao.hcl
chown root:openbao /etc/unambient/openbao.hcl
chmod 0640 /etc/unambient/openbao.hcl
before=$(sha256sum < /etc/unambient/openbao.hcl)
uid_before=$(id -u unambient)
dpkg -i --force-confold /out/unambient_*_all.deb
fails=0
check() { # check NAME COMMAND...
  local name=$1
  shift
  if "$@" > /dev/null 2>&1; then echo "PASS $name"; else echo "FAIL $name"; fails=$((fails + 1)); fi
}
check "the host's openbao.hcl is kept" sh -c '[ "$(sha256sum < /etc/unambient/openbao.hcl)" = "$1" ]' _ "$before"
check "with its owner and mode" sh -c '[ "$(stat -c "%a %U:%G" /etc/unambient/openbao.hcl)" = "640 root:openbao" ]'
check "the package's version sits next to it" test -e /etc/unambient/openbao.hcl.dpkg-dist
check "user unambient is the same user" sh -c '[ "$(id -u unambient)" = "$1" ]' _ "$uid_before"
check "the package is configured" sh -c 'dpkg -s unambient | grep -qx "Status: install ok installed"'
[ "$fails" -eq 0 ]
