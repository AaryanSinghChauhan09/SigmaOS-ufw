use pretty_assertions::assert_eq;
use sigmaos_ufw_lib::{
    compile_nftables, validate_cidr, validate_port, FirewallConfig, FirewallRule, Protocol,
    RuleAction, UfwError,
};

#[test]
fn compile_nftables_enforces_default_deny_and_limit_rule_aaa() {
    // Arrange
    let cfg = FirewallConfig {
        rules: vec![
            FirewallRule {
                action: RuleAction::Limit,
                port: 22,
                protocol: Protocol::Tcp,
                from_cidr: Some("10.0.0.0/8".to_string()),
                comment: Some("ssh".to_string()),
            },
            FirewallRule {
                action: RuleAction::Allow,
                port: 443,
                protocol: Protocol::Any,
                from_cidr: None,
                comment: None,
            },
        ],
        ..FirewallConfig::default()
    };

    // Act
    let nft = compile_nftables(&cfg).expect("valid ufw policy");

    // Assert
    assert!(nft.contains("policy drop;"));
    assert!(
        nft.contains("ip saddr 10.0.0.0/8 tcp dport 22 ct state new limit rate 6/minute accept")
    );
    assert!(nft.contains("tcp dport 443 accept"));
    assert!(nft.contains("udp dport 443 accept"));
}

#[test]
fn validate_port_and_cidr_reject_invalid_inputs_aaa() {
    // Arrange & Act & Assert
    assert_eq!(
        validate_port("0"),
        Err(UfwError::InvalidPort("0".to_string()))
    );
    assert_eq!(
        validate_port("70000"),
        Err(UfwError::InvalidPort("70000".to_string()))
    );
    assert_eq!(
        validate_cidr("192.168.1.1/33"),
        Err(UfwError::InvalidCidr("192.168.1.1/33".to_string()))
    );
}
