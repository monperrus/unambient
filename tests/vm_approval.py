#!/usr/bin/python3 -I
"""End-to-end: unambientd's TrustedScreenConsole asks hardware-sudo's screen; a touch approves trust and import.

Real: unambient._trusted_screen (the console driven in the VM) and unambient._broker.render/render_import (the
exact text a real request shows, built here); hardware-sudo's --approve service, its trusted screen, and the
touch. Not run: OpenBao and the Broker's bookkeeping -- covered by unambient's unit tests. This proves the one
new path: a request unambientd would show goes up on a screen no agent uid can paint, and a YubiKey touch is the
"yes" the Broker waits for.

Run on a host with the VM (pellow), hardware-sudo built there, unambient installed (for render):
    HARDWARE_SUDO=~/oas-build/hwsudo SMORGASBOT=~/oas-build/sb/smorgasbot \
        python3 -I tests/vm_approval.py
"""

import importlib.util
import io
import os
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

from unambient._broker import code_words, render, render_import, trust_ttl

HS = Path(os.environ.get("HARDWARE_SUDO", Path.home() / "workspace/prototypes/hardware-sudo"))
UNAMBIENT = Path(__file__).resolve().parent.parent
os.environ.setdefault("BETTER_SUDO_VM", str(Path.home() / ".cache/better-sudo-vm"))
os.environ.setdefault("SMORGASBOT", str(Path.home() / "oas-build/sb/smorgasbot"))

spec = importlib.util.spec_from_file_location("vm", HS / "tests/vm/vm.py")
vmmod = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(vmmod)
VM, check, ARMED, HELPER = vmmod.VM, vmmod.check, vmmod.ARMED, vmmod.HELPER
APPROVE = "/run/better-sudo-approve.sock"

# The real console, driven once over each request text. Writes the answer per line (yes/no/none).
DRIVER = r"""#!/usr/bin/python3
import sys
sys.path.insert(0, "/opt")
from unambient._trusted_screen import TrustedScreenConsole
sock, out, texts = sys.argv[1], sys.argv[2], sys.argv[3:]
console = TrustedScreenConsole(sock)
with open(out, "w") as f:
    for path in texts:
        console.show(open(path).read())
        answer = console.ask("type yes to approve, anything else to refuse: ", 300)
        f.write((answer or "none") + "\n")
        f.flush()
"""

# The who-asked block a real request carries; here a flagged agent session, as unambientd would show.
REQ = {"pid": 4242, "tty": "pts/3", "cmdline": "unambient trust /srv/app", "agent_ancestors": ["claude"]}


def request_texts() -> tuple[str, str]:
    """The exact text unambientd would show for a trust and an import, from the real render functions."""
    trust = render(REQ, "/srv/app", "a" * 64, code_words(), ["+++ requested", "+smtp-pass"],
                   [("mailer", "smtp-pass", "value")], "0", trust_ttl(""), first=True)
    imp = render_import({**REQ, "cmdline": "unambient import mailer/smtp-pass"}, "mailer", "smtp-pass",
                        length=42, version=0, granted_in=["app"], code=code_words())
    return trust, imp


def package_tar() -> bytes:
    """The unambient package, so `import unambient._trusted_screen` works under /opt in the VM."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for path in sorted((UNAMBIENT / "unambient").rglob("*.py")):
            tar.add(path, arcname=str(path.relative_to(UNAMBIENT)))
    return buf.getvalue()


def main() -> None:
    trust_text, import_text = request_texts()
    with tempfile.TemporaryDirectory() as d:
        vm = VM(d)
        try:
            vm.wait_up()
            vm.install()
            vm.put(package_tar(), "/opt/unambient.tar", "644")
            vm.root("tar -C /opt -xf /opt/unambient.tar")
            vm.put(DRIVER.encode(), "/opt/console.py")
            vm.put(trust_text.encode(), "/opt/trust.txt", "644")
            vm.put(import_text.encode(), "/opt/import.txt", "644")
            vm.root("rm -f /tmp/answers.txt")

            vm.root("id uconsole 2>/dev/null || useradd -M uconsole")
            uid = int(vm.root("id -u uconsole").stdout.decode().strip())
            vm.root(f"rm -f {APPROVE}")
            vm.root(f"systemd-run --collect --unit=approve {HELPER} --approve {uid}:unambient-console")
            time.sleep(1)
            up = vm.root(f"test -S {APPROVE} && echo yes", check=False).stdout
            check("the approval service is up", b"yes" in up,
                  vm.root("systemctl status approve --no-pager -l", check=False).stdout)

            vm.root("rm -f /run/touch /run/bad-key")
            run = "runuser -u uconsole -- python3 /opt/console.py" \
                  f" {APPROVE} /tmp/answers.txt /opt/trust.txt /opt/import.txt"
            driver = subprocess.Popen(
                [*vm.ssh("root"), run],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            time.sleep(3)
            if driver.poll() is not None:
                out = driver.communicate()
                raise SystemExit(f"driver exited early ({driver.returncode}):\n{out[0]!r}\n{out[1]!r}")

            # First: the trust request, on the trusted screen, named by the peer uid.
            first = vm.wait_text("trust request", limit=20)
            check("trust request on the trusted screen", "APPROVAL REQUEST" in first, first)
            check("asker named from the peer uid", "unambient-console" in first, first)
            vm.wait_text(ARMED)
            vm.touch()

            # Second: the import request. A fresh screen; the first must have gone before it comes.
            second = vm.wait_text("import request", limit=20)
            check("import request on the trusted screen", "APPROVAL REQUEST" in second, second)
            vm.wait_text(ARMED)
            vm.touch()

            out = driver.communicate(timeout=60)
            end = time.time() + 12
            while vm.vt() != 7 and time.time() < end:
                time.sleep(0.2)
            check("session restored after the approvals", vm.vt() == 7, (vm.vt(), out))

            answers = vm.root("cat /tmp/answers.txt", check=False).stdout.decode().split()
            check("both requests were answered", len(answers) == 2, answers)
            check("the touch is the 'yes' the Broker waits for", answers == ["yes", "yes"], answers)
        finally:
            vm.root("systemctl stop approve 2>/dev/null", check=False)
            vm.root(f"rm -f {APPROVE}", check=False)
            vm.qemu.terminate()
            if vm.swtpm:
                vm.swtpm.terminate()
    print(f"\nTOTAL FAILURES (check's own counter): {vmmod.failed}", flush=True)


if __name__ == "__main__":
    main()
