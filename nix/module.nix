# NixOS module: OpenBao (nixpkgs' services.openbao) with unambient's configuration, unambientd and
# the first-boot bootstrap. The same units and OpenBao configuration as the Debian package.
self:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.unambient;
in
{
  options.services.unambient = {
    enable = lib.mkEnableOption "unambientd, the broker of OpenBao items, and OpenBao behind it";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.unambient;
      defaultText = lib.literalExpression "unambient.packages.\${system}.unambient";
      description = "The unambient package.";
    };

    console = lib.mkOption {
      type = lib.types.ints.between 1 63;
      default = 12;
      description = "The virtual console unambientd uses as its trusted path (no getty must run there).";
    };

    backupRecipients = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "age1..." ];
      description = ''
        age recipients of the backups and of OpenBao's recovery key, written to
        /etc/unambient/backup-recipients.txt. Empty: provide that file another way before the
        first start of unambientd (the bootstrap refuses to run without it).
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];
    systemd.packages = [ cfg.package ];

    environment.etc = {
      "unambient/openbao.hcl".source = "${cfg.package}/share/unambient/openbao.hcl";
    } // lib.optionalAttrs (cfg.backupRecipients != [ ]) {
      "unambient/backup-recipients.txt".text = lib.concatLines cfg.backupRecipients;
    };

    users.users.unambient = { isSystemUser = true; group = "unambient"; home = "/var/lib/unambient"; };
    users.groups.unambient = { };
    # A static user, not nixpkgs' DynamicUser: unambientd joins its group to reach the socket.
    users.users.openbao = { isSystemUser = true; group = "openbao"; };
    users.groups.openbao = { };

    services.openbao = {
      enable = true;
      settings.listener.unix.type = "unix"; # unused: ExecStart below reads /etc/unambient/openbao.hcl
    };
    systemd.services.openbao = {
      requires = [ "unambient-seal-key.service" ];
      after = [ "unambient-seal-key.service" ];
      serviceConfig = {
        DynamicUser = lib.mkForce false;
        ExecStart = lib.mkForce "${lib.getExe config.services.openbao.package} server -config=/etc/unambient/openbao.hcl";
        LoadCredentialEncrypted = "openbao.seal:/etc/credstore.encrypted/openbao.seal";
        LogsDirectory = "openbao";
        LogsDirectoryMode = "0700";
      };
    };

    systemd.services.unambientd = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.TTYPath = lib.mkIf (cfg.console != 12) "/dev/tty${toString cfg.console}";
    };
    # unambient-bootstrap and unambient-seal-key come from the package's units, pulled by
    # unambientd (Wants) and openbao (Requires).
  };
}
