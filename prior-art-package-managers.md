# Prior art: keeping package installs and builds away from the user's secrets

The problem `design.md` addresses for AI agents is the same one package ecosystems face: code written by someone else runs as the user and can read everything the user can read. This document surveys how package managers, build systems and research address it, and how each approach relates to `design.md`.

## The threat, in two incidents

- **Shai-Hulud (npm, September and November 2025).** A self-replicating worm in install scripts: the first wave's postinstall script fetched TruffleHog, scanned the machine for GitHub, npm and cloud tokens, published them to public GitHub repositories, and used any npm token it found to publish infected versions of the victim's own packages. The second wave moved to preinstall, so it ran even when the install later failed; it is reported to have reached 600–800 packages and over 25,000 GitHub repositories. [Trend Micro], [Check Point], [The Register]
- **s1ngularity (Nx, August 2025).** Malicious Nx releases, live on npm for about five hours, ran a postinstall script that **used the AI coding agents installed on the machine** (Claude Code, Gemini CLI, Amazon Q, with their "skip permissions" flags) to search the filesystem for wallets, tokens and SSH keys, then uploaded what they found to GitHub. GitGuardian counted 2,349 distinct secrets in 1,079 repositories. The entry point was an npm token stolen through a GitHub Actions injection. [Nx postmortem], [Snyk], [StepSecurity]

Both work only because an install script runs with the user's ambient authority. s1ngularity also shows that agents and package managers are one problem: the install script borrowed the agent's reach.

## 1. Do not run package code at install time

- **Go.** Not running code at fetch or build time is an explicit design goal of the Go toolchain: `go get` and `go build` do not execute module code. Past bugs broke it (cgo flags passed to the compiler, GO-2022-0189), and code still runs once the program or its tests run. [Go blog]
- **Python.** Installing a wheel unpacks files and runs no package code; installing an sdist runs its build backend (`setup.py` for setuptools). `pip install --only-binary :all:` and `uv --no-build` refuse sdists. A wheel can still drop a `.pth` file that runs at the next interpreter start. [uv docs], [discuss.python.org]
- **Allowlists of install scripts in the JavaScript ecosystem:**
  - Bun runs dependency lifecycle scripts only for packages in `trustedDependencies` (plus a built-in list of popular packages). [Bun docs]
  - Deno runs none unless approved, with `deno approve-scripts`, `--allow-scripts=npm:<pkg>`, or `allowScripts` in `deno.json`. [Deno docs]
  - pnpm 10 stopped running dependency scripts by default; `onlyBuiltDependencies` (written by `pnpm approve-builds`) lists the exceptions. A bypass through git dependencies' `prepare` scripts (CVE-2025-69264) was closed in 10.26. [pnpm blog], [GHSA-379q-355j-w6rj]
  - npm 12 blocks dependency install scripts unless they are listed in `allowScripts` in `package.json` (`npm approve-scripts`, approvals pinned to versions); npm 11.16 only warns. [npm docs], [GitHub changelog]
  - LavaMoat's `allow-scripts` retrofits the same allowlist onto npm, Yarn and pnpm. [LavaMoat]

**Relation to design.md.** These remove the most common moment of execution, but the allowlist trusts a package, not a run: an allowed package, a compromised update of it, its build, its tests and the program itself still run with every right of the user. In `design.md` the question an install script raises does not arise: whatever runs, inside a run it finds no secret at rest, and the broker gives it only the items of its repo's approved manifest.

## 2. Delay new versions

pnpm (`minimumReleaseAge`, from 10.16, on by default with one day in pnpm 11), npm (`min-release-age`), Yarn and Bun refuse versions younger than a threshold, so that the registry and scanners can catch a malicious release before it is installed. Shai-Hulud and s1ngularity releases were removed within hours to days. [pnpm docs], [Socket]

**Relation to design.md.** A delay shortens exposure to a known class of incident; it is not a boundary. It is complementary: it lowers how often malicious code runs, while `design.md` limits what it reaches when it does.

## 3. Sandbox the build or install process

- **Nix and Guix.** Each build runs as a dedicated build user (`nixbld` group), in Linux namespaces, without network access (except fixed-output fetches) and without files outside the store. The motivation is reproducibility, but the effect is the strongest isolation in mainstream packaging: a build cannot read the user's home or secrets at all. [Nix manual], [NixOS wiki]
- **Cackle (`cargo-acl`, Rust).** Runs build scripts (`build.rs`), `rustc` (hence procedural macros) and tests inside Bubblewrap, and checks per crate which classes of API (filesystem, network, process) its code uses, against a `cackle.toml` policy. The sandbox is not per proc macro: an exception for one applies to all. [Cackle], [Lattimore 2023]
- **The Rust project goal "sandboxed build scripts"** explores a declarative permission interface for build scripts and proc macros. [Rust project goals]
- **Birdcage (Phylum).** An embeddable sandbox library restricting filesystem and network access, used by `phylum npm install`; it states that it is not a complete sandbox. [Birdcage]

**Relation to design.md.** This is the closest prior art. Nix gives each build its own kernel identity (a uid) and lets it reach nothing it was not given, which is the property `design.md` wants for agents. `design.md` differs in three ways: the run keeps the operator's uid (agents must edit the operator's files, which a build sandbox forbids), the run's identity is a root-owned cgroup rather than a uid, and the run can still obtain the secrets its manifest grants, from a broker that identifies it. A package manager invoked inside a run inherits the run's limits; a build sandbox inside a run (Nix, Cackle) narrows them further.

## 4. Permissions per package inside the language runtime

- **Node.js permission model** (`--permission`, `--allow-fs-read`, `--allow-net`; stable). Its documentation states that it is a safeguard against accidental access and gives no security guarantee against malicious code; file descriptors opened before it applies bypass it. [Node.js docs]
- **Deno** grants file, network, environment and subprocess access per process (`--allow-read`, `--allow-env`, …). [Deno blog]
- **LavaMoat** (MetaMask) runs each package in an SES compartment with a per-package policy of the globals and modules it may use. [LavaMoat]
- **Research:**
  - Ferreira, Jia, Sunshine, Kästner, *Containing Malicious Package Updates in npm with a Lightweight Permission System*, ICSE 2021: permissions per package enforced at runtime; 31.9% of npm packages need no file system or network access and can be protected with negligible overhead. [arXiv:2103.05769]
  - Vasilakis et al., *Preventing Dynamic Library Compromise on Node.js via RWX-Based Privilege Reduction* (Mir), CCS 2021: read-write-execute permissions on every field a library can reach, inferred by static analysis; 61 of 63 attacks mitigated. [doi:10.1145/3460120.3484535]
  - Wyss, Wittman, Davidson, De Carli, *Wolf at the Door: Preventing Install-Time Attacks in npm with Latch*, AsiaCCS 2022: a manifest of each package's install-time behavior, produced by tracing its installation in a sandbox, checked against the user's policy. [Latch paper]

**Relation to design.md.** These draw boundaries between packages inside one process, where the kernel sees only one principal; they depend on the runtime having no escape (native addons, `child_process`, file descriptors) and on policies per package. `design.md` draws the boundary at the process tree the kernel attests, which holds whatever language runs inside it, but cannot tell two packages of the same run apart. The two compose: a runtime permission system inside a run limits a package further than the run's manifest.

## 5. Remove the secret

- **Trusted publishing.** PyPI, and npm since July 2025, accept short-lived OIDC credentials from CI instead of long-lived publish tokens; npm revoked all classic tokens on 9 December 2025. A worm then finds no publish token on a developer machine to propagate with. [npm docs], [GitHub changelog]
- **Provenance attestations** (npm, PyPI) bind a release to the CI run that built it, so a release published from a stolen token stands out.

**Relation to design.md.** This is the "eliminate" mode of `design.md` applied to registries: the secret that let Shai-Hulud spread stops existing. It covers publishing only; the tokens an install script steals for everything else (cloud, GitHub, mail) still need the rest of the design.

## Summary

- Package ecosystems converge on not running install code by default (allowlists) and on delaying new versions. Both lower how often hostile code runs; neither limits what it reaches when it runs.
- Build sandboxes (Nix, Cackle) are the prior art that does limit reach, by giving each build its own kernel identity and no access to the user's files.
- Runtime permission systems (Node.js, Deno, LavaMoat, Ferreira et al., Mir, Latch) limit reach per package inside one process.
- None of them delivers secrets to the code that legitimately needs them while denying the rest. `design.md` does: package installs, builds and agents alike run as runs, find no secret at rest, and receive from the broker only what their approved manifest grants.

## Sources

- [Trend Micro]: https://trendmicro.com/en_us/research/25/i/npm-supply-chain-attack.html
- [Check Point]: https://blog.checkpoint.com/research/shai-hulud-2-0-inside-the-second-coming-the-most-aggressive-npm-supply-chain-attack-of-2025/
- [The Register]: https://www.theregister.com/2025/11/24/shai_hulud_npm_worm/
- [Nx postmortem]: https://nx.dev/blog/s1ngularity-postmortem
- [Snyk]: https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package
- [StepSecurity]: https://www.stepsecurity.io/blog/supply-chain-security-alert-popular-nx-build-system-package-compromised-with-data-stealing-malware
- [Go blog]: https://go.dev/blog/supply-chain
- [uv docs]: https://docs.astral.sh/uv/pip/compatibility/
- [discuss.python.org]: https://discuss.python.org/t/pep-517-and-projects-that-cant-install-via-wheels/791
- [Bun docs]: https://bun.com/docs/pm/lifecycle
- [Deno docs]: https://docs.deno.com/runtime/reference/cli/approve_scripts/
- [pnpm blog]: https://pnpm.io/blog/2025/12/29/pnpm-in-2025
- [GHSA-379q-355j-w6rj]: https://osv.dev/vulnerability/GHSA-379q-355j-w6rj
- [npm docs]: https://docs.npmjs.com/cli/v12/commands/npm-install-scripts and https://docs.npmjs.com/trusted-publishers
- [GitHub changelog]: https://github.blog/changelog/2026-06-09-upcoming-breaking-changes-for-npm-v12/ and https://github.blog/changelog/2025-12-09-npm-classic-tokens-revoked-session-based-auth-and-cli-token-management-now-available/
- [LavaMoat]: https://lavamoat.github.io/guides/allow-scripts/ and https://github.com/lavamoat/lavamoat
- [pnpm docs]: https://pnpm.io/supply-chain-security
- [Socket]: https://socket.dev/blog/pnpm-11-adds-new-supply-chain-protection-defaults
- [Nix manual]: https://nix.dev/manual/nix/2.20/installation/multi-user
- [NixOS wiki]: https://wiki.nixos.org/wiki/Translations:Nix_(package_manager)/16/en
- [Cackle]: https://github.com/cackle-rs/cackle
- [Lattimore 2023]: https://davidlattimore.github.io/posts/2023/10/09/making-supply-chain-attacks-harder.html
- [Rust project goals]: https://rust-lang.github.io/rust-project-goals/2024h2/sandboxed-build-script.html
- [Birdcage]: https://github.com/phylum-dev/birdcage
- [Node.js docs]: https://nodejs.org/api/permissions.html
- [Deno blog]: https://deno.com/blog/deno-protects-npm-exploits
- [arXiv:2103.05769]: https://arxiv.org/abs/2103.05769
- [doi:10.1145/3460120.3484535]: https://doi.org/10.1145/3460120.3484535
- [Latch paper]: https://ldklab.github.io/assets/papers/asiaccs22-latch.pdf
