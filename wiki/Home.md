# SigmaOS-ufw

Uncomplicated firewall policy frontend over `nftables` for SigmaOS.

## Architecture
- `src/lib.rs`: port/CIDR/protocol validation and atomic `nftables` script compiler (`compile_nftables`).
- `src/main.rs`: `sigmaos-ufw` CLI (`allow|deny|reject|limit`, `--from CIDR`, `--dry-run`, `--json`).
- `tests/ufw_tests.rs`: 2 AAA integration tests.
