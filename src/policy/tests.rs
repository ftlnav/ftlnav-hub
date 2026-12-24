use super::*;
use serde_yaml::Value;

fn node(parameters: ClientParameters, credential: ProxyCredential) -> Node {
    Node {
        pair_id: Uuid::new_v4(),
        endpoint: Endpoint {
            endpoint_id: Uuid::new_v4(),
            display_name: "合成入口".to_owned(),
            advertise_host: "proxy.example.test".to_owned(),
            advertise_port: 18443,
            enabled: true,
            health: EndpointHealth::Ready,
            parameters,
        },
        credential,
    }
}

#[test]
fn renders_typed_proxies_and_preserves_rule_precedence() -> Result<()> {
    let origin = Url::parse("https://hub.example.test:18444/")?;
    let token = Secret("a".repeat(64));
    let hub_id = Uuid::new_v4();
    let subscription_id = Uuid::new_v4();
    let nodes = [
        node(
            ClientParameters::Hysteria2 {
                server_name: "proxy.example.test".into(),
            },
            ProxyCredential::Hysteria2 {
                password: Secret("synthetic".into()),
            },
        ),
        node(
            ClientParameters::VlessReality {
                server_name: "probe.example.test".into(),
                public_key: "a".repeat(43),
                short_id: "12345678".into(),
            },
            ProxyCredential::VlessReality {
                uuid: Uuid::new_v4(),
            },
        ),
    ];
    let overrides = [
        Override::parse("DOMAIN-SUFFIX,example.test,FORCE_PROXY")?,
        Override::parse("IP-CIDR,192.0.2.1/24,FORCE_DIRECT")?,
        Override::parse("DOMAIN,Reject.Example.Test.,REJECT")?,
    ];
    let probe = Url::parse("https://probe.example.test/health")?;
    let output = render(Profile {
        hub_id,
        subscription_id,
        origin: &origin,
        token: &token,
        policy: PolicyName::CnWhitelistV1,
        routing_mode: RoutingMode::HubLocked,
        group_naming_preset: GroupNamingPreset::MinimalEn,
        overrides: &overrides,
        groups: &[GroupSpec {
            name: "Fast".to_owned(),
            kind: GroupKind::UrlTest,
            endpoints: Vec::new(),
        }],
        nodes: &nodes,
        fallback_probe: Some(&probe),
    })?;
    let yaml: Value = serde_yaml::from_str(&output)?;
    assert_eq!(yaml["mode"].as_str(), Some("rule"));
    assert_eq!(yaml["allow-lan"].as_bool(), Some(false));
    assert_eq!(yaml["proxy-groups"][2]["name"].as_str(), Some("Fast"));
    assert_eq!(yaml["proxy-groups"][2]["type"].as_str(), Some("url-test"));
    assert!(yaml.get("tun").is_none());
    assert_eq!(yaml["proxies"][0]["type"].as_str(), Some("hysteria2"));
    assert_eq!(yaml["proxies"][0]["name"].as_str(), Some("合成入口 #1"));
    assert_eq!(
        yaml["proxies"][0]["skip-cert-verify"].as_bool(),
        Some(false)
    );
    assert_eq!(yaml["proxies"][1]["type"].as_str(), Some("vless"));
    assert_eq!(yaml["proxies"][1]["name"].as_str(), Some("合成入口 #2"));
    assert_eq!(
        yaml["proxies"][1]["flow"].as_str(),
        Some("xtls-rprx-vision")
    );
    assert_eq!(
        yaml["proxies"][1]["reality-opts"]["short-id"].as_str(),
        Some("12345678")
    );
    assert_eq!(
        yaml["proxies"][1]["reality-opts"]["support-x25519mlkem768"].as_bool(),
        Some(true)
    );
    assert_eq!(
        yaml["proxies"][1]["skip-cert-verify"].as_bool(),
        Some(false)
    );
    assert_eq!(
        yaml["proxy-groups"][1]["url"].as_str(),
        Some(probe.as_str())
    );
    let provider = &yaml["rule-providers"]["cn-ip"];
    assert_eq!(provider["behavior"].as_str(), Some("ipcidr"));
    assert_eq!(
        provider["url"].as_str().unwrap(),
        format!("{origin}s/{}/rules/cn-ip", token.0)
    );
    assert_eq!(
        provider["path"].as_str().unwrap(),
        format!("./rules/{hub_id}/{subscription_id}/cn-ip.mrs")
    );
    assert!(yaml["rule-providers"].get("gfw-domain").is_none());
    let rules = yaml["rules"].as_sequence().unwrap();
    assert_eq!(
        rules
            .iter()
            .map(|rule| rule.as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "DOMAIN,reject.example.test,REJECT",
            "IP-CIDR,192.0.2.0/24,DIRECT",
            "DOMAIN-SUFFIX,example.test,PROXY",
            "RULE-SET,private-domain,DIRECT",
            "RULE-SET,private-ip,DIRECT",
            "RULE-SET,cn-domain,DIRECT",
            "RULE-SET,cn-ip,DIRECT",
            "MATCH,PROXY",
        ]
    );
    Ok(())
}

#[test]
fn rejects_conflicting_or_injected_rules() -> Result<()> {
    let first = Override::parse("IP-CIDR6,2001:db8::1/32,REJECT")?;
    let second = Override::parse("IP-CIDR6,2001:db8:1::2/32,FORCE_DIRECT")?;
    assert!(normalize_overrides(&[first, second]).is_err());
    assert!(Override::parse("DOMAIN,example.test\nMATCH,FORCE_DIRECT").is_err());
    assert!(Override::parse("DOMAIN,../example.test,REJECT").is_err());
    assert!(Override::parse("DOMAIN,example.test,REJECT,MATCH").is_err());
    assert!(Override::parse("IP-CIDR,2001:db8::/32,REJECT").is_err());
    Ok(())
}

#[test]
fn client_managed_renders_all_four_naming_presets_and_preserves_overrides() -> Result<()> {
    let origin = Url::parse("https://hub.example.test:18444/")?;
    let token = Secret("b".repeat(64));
    let hub_id = Uuid::new_v4();
    let subscription_id = Uuid::new_v4();
    let nodes = [node(
        ClientParameters::Hysteria2 {
            server_name: "proxy.example.test".into(),
        },
        ProxyCredential::Hysteria2 {
            password: Secret("synthetic".into()),
        },
    )];
    let overrides = [
        Override::parse("DOMAIN-SUFFIX,forced.example.test,FORCE_PROXY")?,
        Override::parse("DOMAIN,blocked.example.test,REJECT")?,
    ];
    for preset in [
        GroupNamingPreset::MinimalEn,
        GroupNamingPreset::Professional,
        GroupNamingPreset::BilingualEmoji,
        GroupNamingPreset::StarWars,
    ] {
        let gn = preset.names();
        let output = render(Profile {
            hub_id,
            subscription_id,
            origin: &origin,
            token: &token,
            policy: PolicyName::GfwBlacklistV1,
            routing_mode: RoutingMode::ClientManaged,
            group_naming_preset: preset,
            overrides: &overrides,
            groups: &[],
            nodes: &nodes,
            fallback_probe: None,
        })?;
        let yaml: Value = serde_yaml::from_str(&output)?;
        assert_eq!(yaml["proxy-groups"][0]["name"].as_str(), Some(gn.proxy));
        assert_eq!(
            yaml["proxy-groups"][1]["name"].as_str(),
            Some(gn.final_group)
        );
        // GfwBlacklistV1 defaults FINAL to DIRECT first, PROXY second!
        assert_eq!(
            yaml["proxy-groups"][1]["proxies"][0].as_str(),
            Some("DIRECT")
        );
        assert_eq!(
            yaml["proxy-groups"][1]["proxies"][1].as_str(),
            Some(gn.proxy)
        );
        assert_eq!(yaml["proxy-groups"][2]["name"].as_str(), Some(gn.gfw));
        assert_eq!(yaml["proxy-groups"][3]["name"].as_str(), Some(gn.cn));
        // All 5 providers emitted in client_managed mode
        for key in [
            "private-domain",
            "private-ip",
            "gfw-domain",
            "cn-domain",
            "cn-ip",
        ] {
            assert!(yaml["rule-providers"].get(key).is_some(), "missing {key}");
        }
        let rules: Vec<&str> = yaml["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(rules[0], "DOMAIN,blocked.example.test,REJECT");
        assert_eq!(
            rules[1],
            format!("DOMAIN-SUFFIX,forced.example.test,{}", gn.proxy)
        );
        assert_eq!(
            rules.last().copied(),
            Some(format!("MATCH,{}", gn.final_group).as_str())
        );
        assert_eq!(yaml["proxies"][0]["name"].as_str(), Some("合成入口"));
    }
    Ok(())
}

#[test]
fn unique_endpoint_display_names_omit_uuid_suffixes_and_reserved_names_disambiguate() -> Result<()>
{
    let origin = Url::parse("https://hub.example.test:18444/")?;
    let token = Secret("c".repeat(64));
    let mut n1 = node(
        ClientParameters::Hysteria2 {
            server_name: "bay94.example.test".into(),
        },
        ProxyCredential::Hysteria2 {
            password: Secret("synthetic-1".into()),
        },
    );
    n1.endpoint.display_name = "Bay 94 Hysteria2".into();
    let mut n2 = node(
        ClientParameters::VlessReality {
            server_name: "bay94.example.test".into(),
            public_key: "a".repeat(43),
            short_id: "12345678".into(),
        },
        ProxyCredential::VlessReality {
            uuid: Uuid::new_v4(),
        },
    );
    n2.endpoint.display_name = "Bay 94 VLESS+REALITY".into();
    let mut n3 = node(
        ClientParameters::Hysteria2 {
            server_name: "pad327.example.test".into(),
        },
        ProxyCredential::Hysteria2 {
            password: Secret("synthetic-2".into()),
        },
    );
    n3.endpoint.display_name = "PROXY".into();

    let output = render(Profile {
        hub_id: Uuid::new_v4(),
        subscription_id: Uuid::new_v4(),
        origin: &origin,
        token: &token,
        policy: PolicyName::CnWhitelistV1,
        routing_mode: RoutingMode::ClientManaged,
        group_naming_preset: GroupNamingPreset::MinimalEn,
        overrides: &[],
        groups: &[],
        nodes: &[n1, n2, n3],
        fallback_probe: None,
    })?;
    let yaml: Value = serde_yaml::from_str(&output)?;
    assert_eq!(
        yaml["proxies"][0]["name"].as_str(),
        Some("Bay 94 Hysteria2")
    );
    assert_eq!(
        yaml["proxies"][1]["name"].as_str(),
        Some("Bay 94 VLESS+REALITY")
    );
    assert_eq!(yaml["proxies"][2]["name"].as_str(), Some("PROXY #1"));
    Ok(())
}
