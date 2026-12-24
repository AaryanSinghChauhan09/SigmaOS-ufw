//! CLI entrypoint for `sigmaos-ufw`.

#![forbid(unsafe_code)]

use sigmaos_ufw_lib::{
    compile_nftables, validate_cidr, validate_port, FirewallConfig, FirewallRule, Protocol,
    RuleAction, UfwError,
};
use std::path::PathBuf;
use std::process::ExitCode;

const DEFAULT_CONFIG: &str = "/etc/sigmaos/ufw.json";

fn print_help() {
    println!(
        "sigmaos-ufw 0.1.0 — Uncomplicated firewall policy frontend\n\
         Usage:\n\
         \x20 sigmaos-ufw status [--config PATH] [--json]\n\
         \x20 sigmaos-ufw enable|disable [--config PATH]\n\
         \x20 sigmaos-ufw reset [--config PATH]\n\
         \x20 sigmaos-ufw list [--config PATH]\n\
         \x20 sigmaos-ufw add <allow|deny|reject|limit> <PORT> [tcp|udp|any] \\\n\
         \x20     [--from CIDR] [--comment TEXT] [--config PATH]\n\
         \x20 sigmaos-ufw delete <N> [--config PATH]\n\
         \x20 sigmaos-ufw compile [--config PATH]\n\n\
         Legacy form `sigmaos-ufw <action> <PORT> [proto] [--from CIDR]` prints\n\
         the nftables ruleset for a transient single-rule config without saving."
    );
}

struct Parsed {
    config: PathBuf,
    json: bool,
    from: Option<String>,
    comment: Option<String>,
    pos: Vec<String>,
}

fn parse_args(args: &[String]) -> Result<Parsed, String> {
    let mut p = Parsed {
        config: PathBuf::from(DEFAULT_CONFIG),
        json: false,
        from: None,
        comment: None,
        pos: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Err("--config requires a path".into());
                };
                p.config = PathBuf::from(v);
            }
            "--json" => p.json = true,
            "--from" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Err("--from requires a CIDR value".into());
                };
                p.from = Some(validate_cidr(v).map_err(|e| e.to_string())?);
            }
            "--comment" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Err("--comment requires text".into());
                };
                p.comment = Some(v.clone());
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag '{other}'"));
            }
            other => p.pos.push(other.to_string()),
        }
        i += 1;
    }
    Ok(p)
}

fn parse_rule(pos: &[String], p: &Parsed) -> Result<FirewallRule, String> {
    if pos.len() < 2 {
        return Err("expected <allow|deny|reject|limit> <PORT> [tcp|udp|any]".into());
    }
    let action = RuleAction::parse(&pos[0]).map_err(|e| e.to_string())?;
    let port = validate_port(&pos[1]).map_err(|e| e.to_string())?;
    let protocol = match pos.get(2) {
        Some(s) => Protocol::parse(s).map_err(|e| e.to_string())?,
        None => Protocol::Tcp,
    };
    Ok(FirewallRule {
        action,
        port,
        protocol,
        from_cidr: p.from.clone(),
        comment: p.comment.clone(),
    })
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("error: {msg}");
    ExitCode::from(2)
}

fn do_add(p: &Parsed, pos: &[String]) -> ExitCode {
    let rule = match parse_rule(pos, p) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    match FirewallConfig::load(&p.config) {
        Ok(mut cfg) => {
            cfg.add_rule(rule);
            match cfg.save(&p.config) {
                Ok(()) => {
                    println!("added rule ({} total)", cfg.rules.len());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e.to_string()),
            }
        }
        Err(e) => fail(&e.to_string()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    // Legacy transient form: `sigmaos-ufw <action> <PORT> [proto] ...`
    // prints nftables for a single-rule config without touching the store.
    // With --config it persists the rule like `add` instead.
    let is_rule_kw = matches!(args[0].as_str(), "allow" | "deny" | "reject" | "limit");
    let has_config = args
        .iter()
        .any(|a| a == "--config" || a.starts_with("--config="));
    if is_rule_kw && !has_config {
        let p = match parse_args(&args) {
            Ok(p) => p,
            Err(e) => return fail(&e),
        };
        match parse_rule(&p.pos, &p) {
            Ok(rule) => {
                let cfg = FirewallConfig {
                    rules: vec![rule],
                    ..FirewallConfig::default()
                };
                return match compile_nftables(&cfg) {
                    Ok(nft) => {
                        if p.json {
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
                    Err(e) => fail(&e.to_string()),
                };
            }
            Err(e) => return fail(&e),
        }
    }

    let p = match parse_args(&args) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let cmd = p.pos.first().map(String::as_str).unwrap_or("");
    let rest = &p.pos[1.min(p.pos.len())..];

    match cmd {
        "status" => match FirewallConfig::load(&p.config) {
            Ok(cfg) => {
                if p.json {
                    match serde_json::to_string_pretty(&cfg) {
                        Ok(j) => println!("{j}"),
                        Err(e) => return fail(&e.to_string()),
                    }
                } else {
                    print!("{}", cfg.summary());
                    for (i, r) in cfg.rules.iter().enumerate() {
                        println!(
                            "\n  [{i}] {} {}/{:?}{}{}",
                            match r.action {
                                RuleAction::Allow => "allow",
                                RuleAction::Deny => "deny",
                                RuleAction::Reject => "reject",
                                RuleAction::Limit => "limit",
                            },
                            r.port,
                            r.protocol,
                            r.from_cidr
                                .as_deref()
                                .map(|c| format!(" from {c}"))
                                .unwrap_or_default(),
                            r.comment
                                .as_deref()
                                .map(|c| format!(" # {c}"))
                                .unwrap_or_default(),
                        );
                    }
                    println!();
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e.to_string()),
        },
        "enable" | "disable" => match FirewallConfig::load(&p.config) {
            Ok(mut cfg) => {
                cfg.enabled = cmd == "enable";
                match cfg.save(&p.config) {
                    Ok(()) => {
                        println!(
                            "firewall {}",
                            if cfg.enabled { "enabled" } else { "disabled" }
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(&e.to_string()),
                }
            }
            Err(e) => fail(&e.to_string()),
        },
        "reset" => match FirewallConfig::default().save(&p.config) {
            Ok(()) => {
                println!("firewall config reset to secure defaults");
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e.to_string()),
        },
        "list" => match FirewallConfig::load(&p.config) {
            Ok(cfg) => {
                if p.json {
                    match serde_json::to_string_pretty(&cfg.rules) {
                        Ok(j) => println!("{j}"),
                        Err(e) => return fail(&e.to_string()),
                    }
                } else {
                    for (i, r) in cfg.rules.iter().enumerate() {
                        println!(
                            "[{i}] {} {} {:?} from={:?} comment={:?}",
                            format!("{:?}", r.action).to_lowercase(),
                            r.port,
                            r.protocol,
                            r.from_cidr,
                            r.comment
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e.to_string()),
        },
        "add" => do_add(&p, rest),
        "allow" | "deny" | "reject" | "limit" => do_add(&p, &p.pos),
        "delete" => {
            let idx: Result<usize, _> = rest.first().unwrap_or(&String::new()).parse();
            match idx {
                Ok(i) => match FirewallConfig::load(&p.config) {
                    Ok(mut cfg) => match cfg.remove_rule(i) {
                        Some(_) => match cfg.save(&p.config) {
                            Ok(()) => {
                                println!("deleted rule {i} ({} remaining)", cfg.rules.len());
                                ExitCode::SUCCESS
                            }
                            Err(e) => fail(&e.to_string()),
                        },
                        None => fail(&UfwError::InvalidRuleIndex(i).to_string()),
                    },
                    Err(e) => fail(&e.to_string()),
                },
                Err(_) => fail("delete requires a numeric rule index"),
            }
        }
        "compile" => match FirewallConfig::load(&p.config) {
            Ok(cfg) => match compile_nftables(&cfg) {
                Ok(nft) => {
                    print!("{nft}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e.to_string()),
            },
            Err(e) => fail(&e.to_string()),
        },
        "" => {
            print_help();
            ExitCode::SUCCESS
        }
        other => fail(&format!("unknown command '{other}'")),
    }
}
