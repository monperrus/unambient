# unambient

Secrets for a Linux workstation where AI coding agents, package installers and scheduled jobs all run as the operator's uid, without ambient authority: no process finds a secret at rest, and each run gets, from a broker that identifies it through the kernel, only the items its repo's approved manifest grants.

- [design.md](design.md): the design.
- [prior-art-package-managers.md](prior-art-package-managers.md): how package ecosystems address the same problem.

Status: design and a working prototype; packaging as a Debian package and a NixOS module is in progress.

License: MIT.
