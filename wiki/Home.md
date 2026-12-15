# SigmaOS-chsh

chsh(1)-compatible login shell changer.

## Overview

`SigmaOS-chsh` is a faithful Rust port of the shadow suite `chsh`
utility: it changes a user's login shell in `/etc/passwd`, enforcing
restricted-shell rules for non-root users and authenticating through
the PAM `chsh` service.

## Component Contract

See `COMPONENT.toml` for the machine-readable contract (`provides`,
`depends_on`, maturity). See `AGENTS.md` for agent/contributor rules.

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector and registry
