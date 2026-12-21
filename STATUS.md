# SigmaOS-chsh — Current Working & Connection Status

## Component

- **Name:** SigmaOS-chsh
- **Description:** chsh(1)-compatible login shell changer
- **Manifest:** `COMPONENT.toml`
- **Agent rules:** `AGENTS.md`

## Working status

- Implementation: Rust crate (`src/lib.rs` + `src/main.rs`), real working code — no stubs.
- Verification gates: `cargo build`, `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`.
- Tests: 15 AAA-pattern integration tests under `tests/`.
- Differential verification: byte-identical stdout/stderr/exit status vs shadow `chsh` 4.13 across the full option/error surface (`-h/--help`, `-R/--root` variants, `-s/--shell`, getopt diagnostics, ambiguous/abbreviated long options, missing args, multi-operand usage errors), user-lookup failures, non-root "You may not change" denials, and the PAM authentication path (identical `Password:` prompt + `PAM: Authentication failure`).
- Faithful port of shadow `chsh.c` + `lib/commonio.c` pwio: env sanitization, `-R` chroot pre-scan (incl. the `-Rfoo` attached-arg quirk), permuting getopt, `getlogin`/`getpwuid` self lookup, `/etc/shells` restricted-shell check, PAM `chsh` service auth, interactive `Login Shell` prompt, `valid_field`, and the passwd lock/backup/rename update.
- Known limitation: the post-PAM `/etc/passwd` write path requires the binary to be setuid-root (like the reference); unprivileged runs stop at `setuid(0)` with "Cannot change ID to root." exactly like a non-setuid reference build.

## Contract

- Provides:  `chsh`
- Depends on:
- Interconnect hook: `tools-sigmaos.sh`

## Connection status

- Part of the SigmaOS multi-repository component ecosystem; single `main` branch per repository.
- Cross-component wiring is declared in `COMPONENT.toml` ([contract] provides/depends_on) and exercised through `tools-sigmaos.sh`.
- Gaps and next milestones are tracked in `COMPONENT.toml` ([maturity]) and the project wiki.

## AI agent rules for future development

See `AGENTS.md` — it is the authoritative rule set.

## Debian-Edition Readiness

SigmaOS ships two base tracks (Arch pacman / Debian trixie apt). Debian-track obligations for this component:

- [ ] `.deb` packaging: lintian-clean build (component `build-deb.sh` or the
      `SigmaOS-pkgs-deb` `trixie-sigmaos` overlay) with a
      `dpkg-parsechangelog`-valid `debian/changelog`.
- [ ] Debian-track semantics: match the reference tool's Debian behavior
      (config paths, exit codes, systemd units). If consumed by the live
      image, add it via `SigmaOS-ISO/iso/debian-live` package lists or `includes.chroot`
      and verify through the `debian-installer-e2e` / `debian-live-build`
      gates rather than the Arch ISO path.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Implemented`
- **Test evidence:** cargo test
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
