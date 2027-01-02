# SigmaOS-ufw — Development Plan

> **Last Updated:** 2027-01-02 · **Domain:** Security, Sandboxing & Identity · **Maturity:** `Beta`

## 1. Current State & Contract

- **Description:** Uncomplicated firewall policy frontend over nftables for SigmaOS
- **Language / Scope:** `Rust` (2 source files, 563 non-empty LOC, 1 test files)
- **Provides:** `ufw`, `firewall-cli`
- **Depends On:** None declared
- **Test Evidence:** cargo test: 5 AAA tests (nftables compile, CIDR/port validation, JSON store round-trip, corrupt-store failure path); cargo clippy -D warnings clean; cargo fmt --check clean

## 2. Open-Source OS Parity Benchmarks

External distributions are referenced strictly as engineering benchmarks; shipped `SigmaOS-ufw` code and docs remain 100% SigmaOS-branded (`GPL-3.0-or-later`).

- **Fleet Domain Benchmarks:** Tails/Parrot ephemeral live hardening, Kali isolated tooling, Linux Landlock/seccomp, AppArmor/SELinux, OpenBSD pledge/unveil, FreeBSD Capsicum, KeePassXC/PAM.
- **Debian / Stable Baseline:** Debian Hardening (`-fPIE`, `_FORTIFY_SOURCE=3`, AppArmor/Landlock) and Tails/Parrot ephemeral `/run` live hardening
- **Cross-Distro Inspiration:** Fedora SELinux enforcing, Kali forensic/audit isolation (`kali-tweaks`, non-root capture), Qubes `qrexec`, and Mint `ufw` defaults
- **Domain Engineering Rule:** Enforce `0700`/`0600` secret file modes, zero hardcoded credentials, opt-in debug modes, and fail-closed auth.

## 3. Phased Development Roadmap

### Phase 1 — Active Milestone
- nftables --check dry-run validation, application profiles, and live nft -f apply path

### Phase 2 — Open-Source OS Parity & Hardening
- Add deterministic negative tests for unauthorized access, malformed tokens, and symlink rejection.
- Audit dependencies and GitHub Actions for supply-chain pinning.
- Document threat model and security defaults in `wiki/`.

### Phase 3 — Fleet Integration & Release Readiness
- Keep `COMPONENT.toml` (`provides`/`depends_on`) and `tools-sigmaos.sh` synced with `SigmaOS/COMPONENTS.toml`.
- Maintain AAA + FIRST unit and `tests/` CLI integration tests (including deterministic failure-path tests).
- Sync `STATUS.md`, `CHANGELOG.md`, and `wiki/` to `origin/main` and `<repo>.wiki.git`.

## 4. Verification Gate

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build
cargo test
```

## 5. See Also

- [Home](Home.md)
- [README](../README.md) · [STATUS](../STATUS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [Future Plan: Linux & BSD Parity](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki/Future-Plan-Linux-and-BSD-Parity)
- [Competitor Parity & Gap Matrix](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki/Competitor-Parity-And-Gap-Matrix)
