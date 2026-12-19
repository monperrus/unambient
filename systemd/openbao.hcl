# OpenBao configuration for unambient (install as /etc/unambient/openbao.hcl).
ui = false

storage "pebbledb" {
  path = "/var/lib/openbao"
}

# The only listener: a unix socket for group openbao, which only unambientd joins
# (SupplementaryGroups=openbao), so unambientd is OpenBao's only client.
# OpenBao 2.7.x applies socket_mode only when socket_user and socket_group are set too.
# Break-glass: set disable_unauthed_generate_root_endpoints = false here, restart, then
# `bao operator generate-root` with the recovery key: /var/lib/unambient/openbao-recovery.age (age, to
# the backup recipients) when unambient-bootstrap initialised OpenBao; an adopted OpenBao keeps its own.
listener "unix" {
  address      = "/run/openbao/openbao.sock"
  socket_mode  = "0660"
  socket_user  = "openbao"
  socket_group = "openbao"
}

seal "static" {
  current_key_id = "unambient-1"
  current_key    = "file:///run/credentials/openbao.service/openbao.seal"
}

audit "file" "file" {
  options {
    file_path = "/var/log/openbao/audit.log"
    mode      = "0600"
  }
}
