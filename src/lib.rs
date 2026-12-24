//! SigmaOS-ufw — Uncomplicated firewall policy frontend compiling to `nftables`.
//!
//! Enforces secure defaults (inbound deny, outbound allow, stateful established/related),
//! validates ports/protocols/CIDRs, supports rate-limiting, and compiles deterministic
//! `table inet sigmaos_ufw` rulesets.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;

/// Errors raised by firewall policy validation and rule compilation.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum UfwError {
    /// Port number must be `1..=65535`.
    #[error("invalid port '{0}'")]
    InvalidPort(String),
    /// Unknown transport protocol.
    #[error("unsupported protocol '{0}'")]
    UnsupportedProtocol(String),
    /// Invalid IP address or CIDR prefix.
    #[error("invalid CIDR target '{0}'")]
    InvalidCidr(String),
    /// Invalid rule action.
    #[error("invalid action '{0}'")]
    InvalidAction(String),
    /// Invalid rule index for delete operations.
    #[error("no rule at index {0}")]
    InvalidRuleIndex(usize),
    /// Config file I/O or (de)serialization failure.
    #[error("config store error: {0}")]
    Store(String),
}

impl From<std::io::Error> for UfwError {
    fn from(e: std::io::Error) -> Self {
        Self::Store(e.to_string())
    }
}

impl From<serde_json::Error> for UfwError {
    fn from(e: serde_json::Error) -> Self {
        Self::Store(e.to_string())
    }
}

/// Default chain policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    /// Drop unmatched packets silently.
    Deny,
    /// Accept unmatched packets.
    Allow,
    /// Reject with ICMP/TCP reset.
    Reject,
}

impl Policy {
    /// Canonical `nftables` policy keyword.
    pub fn as_nft(self) -> &'static str {
        match self {
            Self::Deny => "drop",
            Self::Allow => "accept",
            Self::Reject => "drop",
        }
    }
}

/// Rule action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    /// Accept matching traffic.
    Allow,
    /// Drop matching traffic.
    Deny,
    /// Reject matching traffic.
    Reject,
    /// Rate-limit new connections (`6/minute`).
    Limit,
}

impl RuleAction {
    /// Parse action keyword.
    pub fn parse(raw: &str) -> Result<Self, UfwError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            "reject" => Ok(Self::Reject),
            "limit" => Ok(Self::Limit),
            other => Err(UfwError::InvalidAction(other.to_string())),
        }
    }
}

/// Transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// TCP (`tcp`).
    Tcp,
    /// UDP (`udp`).
    Udp,
    /// Either TCP or UDP (`any`).
    Any,
}

impl Protocol {
    /// Parse protocol name.
    pub fn parse(raw: &str) -> Result<Self, UfwError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "any" => Ok(Self::Any),
            other => Err(UfwError::UnsupportedProtocol(other.to_string())),
        }
    }
}

/// Single firewall rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    /// Allow, deny, reject, or limit.
    pub action: RuleAction,
    /// Destination port (`1..=65535`).
    pub port: u16,
    /// Transport protocol.
    pub protocol: Protocol,
    /// Optional source IP/CIDR filter (e.g. `192.168.1.0/24`).
    pub from_cidr: Option<String>,
    /// Optional human-readable comment.
    pub comment: Option<String>,
}

/// Complete firewall policy state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallConfig {
    /// Whether firewall enforcement is active.
    pub enabled: bool,
    /// Default inbound policy (`Policy::Deny` by default).
    pub default_incoming: Policy,
    /// Default outbound policy (`Policy::Allow` by default).
    pub default_outgoing: Policy,
    /// Ordered user rules.
    pub rules: Vec<FirewallRule>,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_incoming: Policy::Deny,
            default_outgoing: Policy::Allow,
            rules: Vec::new(),
        }
    }
}

/// Validate a port number (`1..=65535`).
pub fn validate_port(raw: &str) -> Result<u16, UfwError> {
    let p: u16 = raw
        .trim()
        .parse()
        .map_err(|_| UfwError::InvalidPort(raw.to_string()))?;
    if p == 0 {
        return Err(UfwError::InvalidPort(raw.to_string()));
    }
    Ok(p)
}

/// Validate an IPv4/IPv6 address or CIDR block (`addr/prefix`).
pub fn validate_cidr(raw: &str) -> Result<String, UfwError> {
    let s = raw.trim();
    if let Some((ip_str, prefix_str)) = s.split_once('/') {
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| UfwError::InvalidCidr(s.to_string()))?;
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|_| UfwError::InvalidCidr(s.to_string()))?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(UfwError::InvalidCidr(s.to_string()));
        }
        Ok(format!("{ip}/{prefix}"))
    } else {
        let ip: IpAddr = s
            .parse()
            .map_err(|_| UfwError::InvalidCidr(s.to_string()))?;
        Ok(ip.to_string())
    }
}

/// Compile [`FirewallConfig`] into an atomic `nftables` script.
pub fn compile_nftables(cfg: &FirewallConfig) -> Result<String, UfwError> {
    let mut out = String::new();
    out.push_str("#!/usr/sbin/nft -f\n");
    out.push_str("table inet sigmaos_ufw\n");
    out.push_str("delete table inet sigmaos_ufw\n");
    if !cfg.enabled {
        return Ok(out);
    }

    out.push_str("table inet sigmaos_ufw {\n");
    out.push_str(&format!(
        "  chain input {{\n    type filter hook input priority 0; policy {};\n    iif \"lo\" accept\n    ct state established,related accept\n    ct state invalid drop\n",
        cfg.default_incoming.as_nft()
    ));

    for rule in &cfg.rules {
        if rule.port == 0 {
            return Err(UfwError::InvalidPort("0".to_string()));
        }
        let src_clause = match &rule.from_cidr {
            Some(c) => {
                let valid = validate_cidr(c)?;
                if valid.contains(':') {
                    format!("ip6 saddr {valid} ")
                } else {
                    format!("ip saddr {valid} ")
                }
            }
            None => String::new(),
        };
        let verdict = match rule.action {
            RuleAction::Allow => "accept",
            RuleAction::Deny => "drop",
            RuleAction::Reject => "reject",
            RuleAction::Limit => "ct state new limit rate 6/minute accept",
        };
        let protos: &[&str] = match rule.protocol {
            Protocol::Tcp => &["tcp"],
            Protocol::Udp => &["udp"],
            Protocol::Any => &["tcp", "udp"],
        };
        for proto in protos {
            out.push_str(&format!(
                "    {src_clause}{proto} dport {} {verdict}\n",
                rule.port
            ));
        }
    }

    out.push_str("  }\n");
    out.push_str(&format!(
        "  chain output {{\n    type filter hook output priority 0; policy {};\n  }}\n",
        cfg.default_outgoing.as_nft()
    ));
    out.push_str("}\n");
    Ok(out)
}

impl FirewallConfig {
    /// Append a validated rule to the policy.
    pub fn add_rule(&mut self, rule: FirewallRule) {
        self.rules.push(rule);
    }

    /// Remove the rule at `index` (0-based). Returns `None` if out of range.
    pub fn remove_rule(&mut self, index: usize) -> Option<FirewallRule> {
        if index < self.rules.len() {
            Some(self.rules.remove(index))
        } else {
            None
        }
    }

    /// Load policy from a JSON config file; missing file yields defaults.
    pub fn load(path: &Path) -> Result<Self, UfwError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(serde_json::from_str(&text)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Persist policy to a JSON config file (pretty-printed, atomic-ish).
    pub fn save(&self, path: &Path) -> Result<(), UfwError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let text = serde_json::to_string_pretty(self)?;
        std::fs::write(path, format!("{text}\n"))?;
        Ok(())
    }

    /// One-line human summary for `status` output.
    pub fn summary(&self) -> String {
        let state = if self.enabled { "active" } else { "inactive" };
        format!(
            "Status: {state}\nDefault: deny (incoming), allow (outgoing)\nRules: {}",
            self.rules.len()
        )
    }
}
