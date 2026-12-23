# AGENTS.md — SigmaOS-chsh

## Build & Test

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Rules

- GPL-3.0-or-later. SigmaOS identity only; no upstream project references.
- No hardcoded secrets — env vars or secret manager only.
- Single `main` branch; tests follow AAA pattern.
- Component manifest: `COMPONENT.toml`. Interconnect: `tools-sigmaos.sh`.
- NO DEMO & NO STUB — real working code only.
- Fidelity target: byte-identical observable behaviour vs the reference
  tool where applicable.
- `unsafe` is confined to FFI blocks (getpwnam_r/getpwuid_r, usershell,
  lckpwdf, PAM, chroot/setuid).

## Component notes

- chsh(1)-compatible login-shell changer (shadow 4.13):
  `chsh [-s SHELL] [-R DIR] [LOGIN]`, process_root_flag pre-scan,
  permuting getopt_long("hR:s:"), getpwnam/getpwuid + getlogin lookup,
  /etc/shells restricted-shell rules, PAM "chsh" service auth
  (pam_start/authenticate/acct_mgmt via misc_conv), interactive
  "Login Shell" prompt, valid_field checks, and the pwio /etc/passwd
  update (passwd.PID->passwd.lock hardlink protocol, passwd- backup,
  passwd+ atomic rename, lckpwdf).

## Repository Skill

- Read `.agents/skills/sigmaos-chsh-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.
