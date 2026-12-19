#!/usr/bin/env bash
# Install the built .deb next to upstream's OpenBao .deb in a fresh Ubuntu container and check what
# the package puts in place. No TPM and no systemd as PID 1 here: the bootstrap itself runs in the
# NixOS VM test (flake.nix) and in tests/test_bootstrap.py.
#   docker run --rm -v "$PWD:/src:ro" -v "$PWD/dist:/out:ro" -e OPENBAO_DEB=/out/openbao.deb ubuntu:26.04 bash /src/ci/test-deb.sh
set -Eeuo pipefail
trap 'echo "test-deb: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq apparmor "${OPENBAO_DEB:?}" /out/unambient_*_all.deb > /dev/null
fails=0
check() { # check NAME COMMAND...
  local name=$1
  shift
  if "$@" > /dev/null 2>&1; then echo "PASS $name"; else echo "FAIL $name"; fails=$((fails + 1)); fi
}
check "system user unambient exists, with no login shell" sh -c 'getent passwd unambient | grep -q ":/usr/sbin/nologin$"'
check "AppArmor profiles, abstraction and mode tunable are installed" \
  test -f /etc/apparmor.d/unambient-agent -a -f /etc/apparmor.d/abstractions/unambient-agent -a -f /etc/apparmor.d/tunables/unambient
check "the mode tunable ships in observe mode" grep -qx '$unambient_enforce = false' /etc/apparmor.d/tunables/unambient
check "the profiles compile in observe mode" apparmor_parser -Q -K /etc/apparmor.d/unambient-agent
check "the profiles compile in enforce mode" sh -c 'd=$(mktemp -d) && cp -r /etc/apparmor.d/. "$d" && sed -i "s/= false/= true/" "$d/tunables/unambient" && apparmor_parser -Q -K -b "$d" "$d/unambient-agent"'
check "both profiles are defined" sh -c '[ "$(apparmor_parser -Q -K -N /etc/apparmor.d/unambient-agent | sort | tr "\n" " ")" = "unambient-agent unambient-agent-tools " ]'
check "group openbao exists (from the openbao package)" getent group openbao
check "the three commands answer --help" sh -c 'unambient --help && unambientd --help && unambient-bootstrap --help'
check "their man pages are in the package" sh -c 'for c in unambient unambientd unambient-bootstrap; do dpkg -L unambient | grep -qx "/usr/share/man/man1/$c.1.gz"; done'
check "OpenBao's configuration is a conffile" grep -qx /etc/unambient/openbao.hcl /var/lib/dpkg/info/unambient.conffiles
check "its socket is 0660 for group openbao" sh -c 'grep -q "socket_mode  = \"0660\"" /etc/unambient/openbao.hcl && grep -q "socket_group = \"openbao\"" /etc/unambient/openbao.hcl'
check "the OpenBao drop-in is installed" test -f /usr/lib/systemd/system/openbao.service.d/unambient.conf
check "the units verify" systemd-analyze verify --recursive-errors=no \
  /usr/lib/systemd/system/unambientd.service /usr/lib/systemd/system/unambient-bootstrap.service \
  /usr/lib/systemd/system/unambient-seal-key.service
# OpenBao, as user openbao with the shipped configuration and a stand-in seal key, as its unit would run it.
install -d -m 0755 -o root /run/credentials/openbao.service
head -c 32 /dev/urandom > /run/credentials/openbao.service/openbao.seal
chmod 0444 /run/credentials/openbao.service/openbao.seal
install -d -o openbao -g openbao -m 0700 /var/lib/openbao /var/log/openbao
install -d -o openbao -g openbao -m 0755 /run/openbao
setpriv --reuid=openbao --regid=openbao --init-groups bao server -config=/etc/unambient/openbao.hcl > /tmp/bao.log 2>&1 &
for _ in $(seq 50); do [ -S /run/openbao/openbao.sock ] && break; sleep 0.2; done
check "OpenBao starts with the shipped configuration" test -S /run/openbao/openbao.sock
check "its socket is 660 openbao:openbao" sh -c '[ "$(stat -c "%a %U:%G" /run/openbao/openbao.sock)" = "660 openbao:openbao" ]'
# bao status: 2 = reached an uninitialised server, 1 = could not connect.
check "unambient (in group openbao by its unit) reaches it" sh -c 'setpriv --reuid=unambient --regid=unambient --groups=openbao \
  env HOME=/tmp BAO_ADDR=unix:///run/openbao/openbao.sock bao status; [ $? -eq 2 ]'
check "a user outside group openbao does not" sh -c 'setpriv --reuid=nobody --regid=nogroup --clear-groups \
  env HOME=/tmp BAO_ADDR=unix:///run/openbao/openbao.sock bao status; [ $? -eq 1 ]'
kill %1 || true
check "unambientd is enabled at boot" test -L /etc/systemd/system/multi-user.target.wants/unambientd.service
check "OpenBao was not initialised at install (no recipients yet)" test ! -e /etc/credstore.encrypted/unambient.bao-token
apt-get purge -y -qq unambient > /dev/null
check "purge removes the configuration" test ! -e /etc/unambient/openbao.hcl
[ "$fails" -eq 0 ]
