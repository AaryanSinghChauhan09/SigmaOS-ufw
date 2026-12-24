# SigmaOS-ufw — Status, Connections & AI Agent Rules

> **Last Inspected:** 2026-12-23 · **License:** `GPL-3.0-or-later` · **Maturity:** `Beta`

## 1. Current Working Status

- **Description:** Uncomplicated firewall policy frontend over nftables for SigmaOS
- **Category / Domain:** `system` (Security, Sandboxing & Identity)
- **Primary Language:** `Rust` · **Source Files:** 2 · **Dedicated Test Files:** 1
- **Rust Safety Guard (`#![forbid(unsafe_code)]`):** Yes

## 2. Connections

- **Provides:** `ufw`, `firewall-cli`
- **Depends On:** None declared

## 3. AI Agent Rules & Competitor Parity

- Read `.agents/skills/sigmaos-ufw-maintenance/SKILL.md` before making changes.
- **Comparable Open-Source OS Benchmarks:** Tails/Parrot ephemeral live hardening, Kali isolated tooling, Linux Landlock/seccomp, AppArmor/SELinux, OpenBSD pledge/unveil, FreeBSD Capsicum, KeePassXC/PAM.
- Follow SigmaOS engineering standards: no stubs, SigmaOS identity only, single `main` branch, zero hardcoded secrets, AAA + FIRST tests.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Beta`
- **Next milestone:** nftables --check dry-run validation, application profiles, and live nft -f apply path
- **Test evidence:** cargo test: 5 AAA tests (nftables compile, CIDR/port validation, JSON store round-trip, corrupt-store failure path); cargo clippy -D warnings clean; cargo fmt --check clean
- Declared next milestone: nftables --check dry-run validation, application profiles, and live nft -f apply path
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
