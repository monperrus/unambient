#!/usr/bin/env bash
# Build the .deb and run lintian, inside a fresh Ubuntu container (CI, or locally with rootless docker):
#   docker run --rm -v "$PWD:/src:ro" -v "$PWD/dist:/out" ubuntu:26.04 bash /src/ci/build-deb.sh
# Writes /out/unambient_<version>_all.deb and /out/lintian.txt; exits non-zero on a lintian error or warning.
set -Eeuo pipefail
trap 'echo "build-deb: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends build-essential devscripts lintian equivs > /dev/null
rm -rf /build && cp -a /src /build && cd /build
rm -rf .venv dist .git
mk-build-deps --install --remove --tool 'apt-get -y -qq --no-install-recommends' debian/control > /dev/null
rm -f unambient-build-deps_*
dpkg-buildpackage -us -uc -b
cp ../unambient_*_all.deb /out/
lintian --fail-on error,warning --info ../unambient_*.changes | tee /out/lintian.txt
