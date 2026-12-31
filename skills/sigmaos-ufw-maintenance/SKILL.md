---
name: sigmaos-ufw-maintenance
description: Maintenance rules, current status, competitor gap analysis, and verification gates for SigmaOS-ufw.
---

# SigmaOS-ufw — Component Maintenance Skill

Use this skill whenever modifying `SigmaOS-ufw` code, tests, manifests, or documentation.

## 1. Component Identity

| Field | Value |
|-------|-------|
| **Name** | `SigmaOS-ufw` |
| **Kebab** | `ufw` |
| **Description** | Uncomplicated firewall policy frontend over nftables |
| **Version** | 0.1.0 |
| **Kind** | component |
| **Category** | Network |
| **Language** | rust |
| **License** | GPL-3.0-or-later |
| **Tier** | Tier 2 |
| **Provides** | ufw, firewall-cli |
| **Depends on** | None declared |

## 2. Current Status

- **Working State:** Implemented — see `src/lib.rs` + `src/main.rs`; domain logic is real, not scaffold.
- **Maturity:** Beta
- **Test Evidence:** 5 AAA tests (nftables compile, CIDR/port validation, JSON store round-trip, corrupt-store failure path); fmt/clippy clean.
- **Next Milestone:** nftables --check dry-run validation, application profiles, and live nft -f apply path
- **CI Workflows:** see `.github/workflows/`
- **Git State:** `main`, pushed to origin.

## 3. Rules & Guidelines

### 3.1 Non-Negotiable Directives (all SigmaOS repos)

- **SigmaOS Identity Only:** No upstream distro names, trademarks, or project references in shipped code, CLI output, comments, or UI strings. Internal skills and gap matrices may name competitors for benchmarking only.
- **No Demo, No Stub:** Every scaffold, `todo!()`, `unimplemented!()`, or dummy output must be real, tested, production-ready code before the work is considered done.
- **No Unsafe Code:** Rust crates enforce `#![forbid(unsafe_code)]` at the crate root. Exceptions only for kernel/driver/FFI crates with explicit, justified, reviewed `unsafe` blocks.
- **GPL-3.0-or-later:** All SigmaOS components carry `GPL-3.0-or-later`. Never introduce an incompatible license or strip license headers.
- **Zero Hardcoded Secrets:** No API keys, tokens, passwords, or private keys in source, configuration files, or logs.

### 3.2 Component-Specific Rules

- **Policy model:** rules compile to nftables; invalid CIDR/port specs are rejected at parse time, never emitted.
- **Store integrity:** the JSON rule store fails loudly on corruption; no silent reset to defaults.
- **Safe defaults:** default posture is deny-incoming; enabling the firewall is explicit, never implicit.

### 3.3 Build & Test Commands

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build
cargo test
```

Gates are offline-safe. AAA pattern mandatory for new tests; failure/malformed-input paths must be covered.

### 3.4 Competitor Gap Analysis

| Capability | Reference (ufw, firewalld, OpenSnitch, pfSense-style frontends) | SigmaOS-ufw |
|---|---|---|
| Policy→nftables compile | ufw | implemented | 5 AAA tests |
| Rule store | ufw user.rules | implemented | JSON round-trip + corrupt path |
| nft -f apply | nftables | missing | next milestone |
| App profiles | ufw app list | missing | next milestone |

### 3.5 Security & Documentation Notes

- Fail-fast errors; no silent fallback to insecure defaults.
- Destructive operations default to dry-run where applicable.
- Docs live in `README.md` + GitHub Wiki; keep `docs/` minimal.

## 4. Verification Checklist Before Commit

- [ ] `cargo fmt --all -- --check` clean
- [ ] `cargo clippy --all-targets --all-features -- -D warnings` clean
- [ ] `cargo test` green (AAA tests for every new path)
- [ ] `COMPONENT.toml` maturity/test_evidence updated
- [ ] `STATUS.md` / `AI-AGENT-STATUS.md` regenerated
- [ ] Commit on `main`, push `origin main`
