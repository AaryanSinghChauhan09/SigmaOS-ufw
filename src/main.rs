//! CLI entrypoint for `sigmaos-ufw`.

#![forbid(unsafe_code)]

use sigmaos_ufw_lib::{
    compile_nftables, validate_cidr, validate_port, FirewallConfig, FirewallRule, Protocol,
    RuleAction,
};
use std::process::ExitCode;

fn print_help() {
    println!(
        "sigmaos-ufw 0.1.0 — Uncomplicated firewall policy frontend\n\
         Usage: sigmaos-ufw [--dry-run] [--json] <allow|deny|reject|limit> <PORT> [tcp|udp|any] [--from CIDR]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let mut json = false;
    let mut from_cidr: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => {}
            "--json" => json = true,
            "--from" => {
                i += 1;
                let Some(c) = args.get(i) else {
                    eprintln!("error: --from requires a CIDR value");
                    return ExitCode::from(2);
                };
                match validate_cidr(c) {
                    Ok(valid) => from_cidr = Some(valid),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            other if other.starts_with('-') => {
                eprintln!("error: unknown flag '{other}'");
                return ExitCode::from(2);
            }
            other => pos.push(other.to_string()),
        }
        i += 1;
    }

    if pos.len() < 2 {
        eprintln!("error: expected <allow|deny|reject|limit> <PORT>");
        return ExitCode::from(2);
    }

    let action = match RuleAction::parse(&pos[0]) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let port = match validate_port(&pos[1]) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let protocol = match pos.get(2).map(|s| Protocol::parse(s)) {
        Some(Ok(p)) => p,
        Some(Err(e)) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
        None => Protocol::Tcp,
    };

    let cfg = FirewallConfig {
        rules: vec![FirewallRule {
            action,
            port,
            protocol,
            from_cidr,
            comment: None,
        }],
        ..FirewallConfig::default()
    };

    match compile_nftables(&cfg) {
        Ok(nft) => {
            if json {
                let esc = nft
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n");
                println!("{{\"default_incoming\":\"drop\",\"rules\":1,\"nftables\":\"{esc}\"}}");
            } else {
                print!("{nft}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
