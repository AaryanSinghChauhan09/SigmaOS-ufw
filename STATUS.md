# SigmaOS-ufw — Status, Connections & AI Agent Rules

> **Last Inspected:** 2026-12-23 · **License:** `GPL-3.0-or-later` · **Maturity:** `Scaffold`

## 1. Current Working Status

- **Description:** Uncomplicated firewall policy frontend over nftables for SigmaOS
- **Category / Domain:** `system` (Security, Sandboxing & Identity)
- **Primary Language:** `Rust` · **Source Files:** 2 (320 non-empty LOC) · **Dedicated Test Files:** 1
- **Rust Safety Guard (`#![forbid(unsafe_code)]`):** Yes

## 2. Connections

- **Provides:** `ufw`, `firewall-cli`
- **Depends On:** None declared

## 3. AI Agent Rules & Competitor Parity

- Read `.agents/skills/sigmaos-ufw-maintenance/SKILL.md` before making changes.
- **Comparable Open-Source OS Benchmarks:** Tails/Parrot ephemeral live hardening, Kali isolated tooling, Linux Landlock/seccomp, AppArmor/SELinux, OpenBSD pledge/unveil, FreeBSD Capsicum, KeePassXC/PAM.
- Follow SigmaOS engineering standards: no stubs, SigmaOS identity only, single `main` branch, zero hardcoded secrets, AAA + FIRST tests.
