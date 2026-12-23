# SigmaOS-chsh

chsh(1)-compatible login shell changer.

Part of the SigmaOS multi-repository component ecosystem.

## Usage

```sh
chsh [-s SHELL] [-R CHROOT_DIR] [LOGIN]
chsh -l   # (not supported by this port; use /etc/shells)
```

Changes the login shell recorded in `/etc/passwd`. Non-root users may
only change their own shell, must authenticate via PAM, and are limited
to shells listed in `/etc/shells`.

## Build & Test

```sh
cargo build
cargo test
```

## License

GPL-3.0-or-later — see [LICENSE](LICENSE).

## What's next

- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-meta](https://github.com/AaryanSinghChauhan09/SigmaOS-meta) — fleet status & agent guide
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers
