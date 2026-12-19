# A NixOS VM with a software TPM: the first boot bootstraps OpenBao for unambientd, a reboot unseals
# it from the TPM, OpenBao's socket admits unambientd only, and a backup decrypts.
self:
{ pkgs, ... }:
{
  name = "unambient";

  nodes.machine = { ... }: {
    imports = [ self.nixosModules.unambient ];
    services.unambient.enable = true;
    virtualisation.tpm.enable = true;
    environment.systemPackages = [ pkgs.age pkgs.openbao pkgs.jq ];
    users.users.alice = { isNormalUser = true; };
  };

  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")

    with subtest("without recipients the bootstrap refuses and nothing is initialised"):
        machine.fail("systemctl is-active unambientd")
        machine.succeed("systemctl show -p ConditionResult --value unambientd | grep -qx no")  # skipped, not failing
        machine.fail("systemctl is-failed unambientd")
        machine.succeed("test -e /etc/credstore.encrypted/openbao.seal")  # the seal key needs no recipients
        machine.fail("test -e /etc/credstore.encrypted/unambient.bao-token")

    with subtest("with recipients, the first start bootstraps"):
        machine.succeed("age-keygen -pq=false -o /root/backup.key 2>/dev/null")  # unambient encrypts to X25519 and YubiKey P-256 only
        machine.succeed("install -d /etc/unambient && age-keygen -y /root/backup.key > /etc/unambient/backup-recipients.txt")
        machine.succeed("systemctl restart unambient-bootstrap unambientd")
        machine.wait_for_unit("unambientd.service")
        # active (Type=simple) comes before the socket is bound
        machine.wait_for_file("/run/unambient/trust.sock")
        machine.succeed("test -e /etc/credstore.encrypted/unambient.bao-token")
        machine.succeed("test -s /var/lib/unambient/openbao-recovery.age")
        machine.succeed("age -d -i /root/backup.key /var/lib/unambient/openbao-recovery.age | grep -q .")

    with subtest("OpenBao's socket admits group openbao only"):
        machine.succeed("[ \"$(stat -c '%a %U:%G' /run/openbao/openbao.sock)\" = '660 openbao:openbao' ]")
        machine.succeed("systemctl show -p SupplementaryGroups --value unambientd | grep -qw openbao")
        rc, _ = machine.execute("su alice -c 'HOME=/tmp BAO_ADDR=unix:///run/openbao/openbao.sock bao status'")
        assert rc == 1, f"alice reached OpenBao (bao status exit {rc})"

    with subtest("a reboot unseals OpenBao from the TPM and brings unambientd back"):
        machine.shutdown()
        machine.start()
        machine.wait_for_unit("unambientd.service")
        # active (Type=simple) comes before the socket is bound
        machine.wait_for_file("/run/unambient/trust.sock")
        machine.succeed("BAO_ADDR=unix:///run/openbao/openbao.sock HOME=/tmp bao status -format=json | jq -e '.sealed == false'")

    with subtest("an operator's backup decrypts with a recipient's identity"):
        machine.succeed("su alice -c 'unambient whoami' | jq -e '.uid > 0'")
        machine.succeed("su alice -c 'unambient backup -o /tmp/b.age'")
        machine.succeed("age -d -i /root/backup.key /tmp/b.age | jq -e '.format == \"unambient-backup/1\"'")
  '';
}
