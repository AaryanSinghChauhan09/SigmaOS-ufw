# SigmaOS-ufw

Uncomplicated firewall policy frontend compiling to `nftables` (`table inet sigmaos_ufw`) for SigmaOS.

- Enforces secure defaults (`policy drop` incoming, `policy accept` outgoing, stateful `established,related`, `invalid drop`).
- Validates ports (`1..=65535`), protocols (`tcp`/`udp`/`any`), IPv4/IPv6 CIDRs, and `limit` rate-limiting (`6/minute`).
- `#![forbid(unsafe_code)]`, `GPL-3.0-or-later`.
