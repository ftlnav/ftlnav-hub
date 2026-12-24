use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::IpAddr,
    str::FromStr,
};

use crate::{rules::MAX_COMPRESSED_BYTES, subscriptions::Scope};
use anyhow::{Context, Result, bail, ensure};
use ftlnav_spec::{ClientParameters, Endpoint, EndpointHealth, ProxyCredential, RuleSet, Secret};
use ipnet::IpNet;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    #[default]
    ClientManaged,
    HubLocked,
}

impl RoutingMode {
    pub fn legacy_default() -> Self {
        Self::HubLocked
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientManaged => "client_managed",
            Self::HubLocked => "hub_locked",
        }
    }
}

impl fmt::Display for RoutingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RoutingMode {
    type Err = anyhow::Error;
    fn from_str(value: &str) -> Result<Self> {
        match value.trim() {
            "client_managed" | "client-managed" => Ok(Self::ClientManaged),
            "hub_locked" | "hub-locked" => Ok(Self::HubLocked),
            _ => bail!("unknown routing mode (expected client_managed or hub_locked)"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupNamingPreset {
    #[default]
    MinimalEn,
    Professional,
    BilingualEmoji,
    StarWars,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupNames {
    pub proxy: &'static str,
    pub final_group: &'static str,
    pub gfw: &'static str,
    pub cn: &'static str,
    pub fallback: &'static str,
}

impl GroupNamingPreset {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MinimalEn => "minimal_en",
            Self::Professional => "professional",
            Self::BilingualEmoji => "bilingual_emoji",
            Self::StarWars => "star_wars",
        }
    }

    pub fn names(self) -> GroupNames {
        match self {
            Self::MinimalEn => GroupNames {
                proxy: "PROXY",
                final_group: "FINAL",
                gfw: "GFW",
                cn: "CN",
                fallback: "FTL-FALLBACK",
            },
            Self::Professional => GroupNames {
                proxy: "Outbound-Proxy",
                final_group: "Default-Route",
                gfw: "Restricted-Net",
                cn: "CN-Direct",
                fallback: "Auto-Failover",
            },
            Self::BilingualEmoji => GroupNames {
                proxy: "🚀 节点选择 (PROXY)",
                final_group: "🐟 兜底分流 (FINAL)",
                gfw: "🧱 受限名单 (GFW)",
                cn: "🇨🇳 国内直连 (CN)",
                fallback: "⚡ 自动容灾",
            },
            Self::StarWars => GroupNames {
                proxy: "🚀 超空间跃迁 (Hyperdrive)",
                final_group: "🌌 航线总控 (Navicomputer)",
                gfw: "🛡️ 帝国封锁区 (Blockade)",
                cn: "🪐 核心星区 (Core Worlds)",
                fallback: "⚡ 千年隼优选 (Falcon)",
            },
        }
    }

    pub fn all_presets_json() -> serde_json::Value {
        let items: Vec<serde_json::Value> = [
            (Self::MinimalEn, "Minimal English", "简洁英文版"),
            (Self::Professional, "Professional", "专业版"),
            (Self::BilingualEmoji, "Bilingual + Emoji", "中英 Emoji 版"),
            (Self::StarWars, "Star Wars", "星球大战版"),
        ]
        .into_iter()
        .map(|(preset, label_en, label_zh)| {
            let n = preset.names();
            serde_json::json!({
                "id": preset.as_str(),
                "label_en": label_en,
                "label_zh": label_zh,
                "slots": {
                    "proxy": n.proxy,
                    "final": n.final_group,
                    "gfw": n.gfw,
                    "cn": n.cn,
                    "fallback": n.fallback,
                }
            })
        })
        .collect();
        serde_json::Value::Array(items)
    }
}

impl fmt::Display for GroupNamingPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GroupNamingPreset {
    type Err = anyhow::Error;
    fn from_str(value: &str) -> Result<Self> {
        match value.trim() {
            "minimal_en" | "minimal-en" => Ok(Self::MinimalEn),
            "professional" => Ok(Self::Professional),
            "bilingual_emoji" | "bilingual-emoji" => Ok(Self::BilingualEmoji),
            "star_wars" | "star-wars" => Ok(Self::StarWars),
            _ => bail!("unknown group naming preset"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyName {
    #[default]
    DefaultProxy,
    DefaultDirect,
    CnWhitelistV1,
    GfwBlacklistV1,
}

impl PolicyName {
    pub fn providers(self) -> Vec<RuleSet> {
        let mut sets = vec![RuleSet::PrivateDomain, RuleSet::PrivateIp];
        match self {
            Self::CnWhitelistV1 => sets.extend([RuleSet::CnDomain, RuleSet::CnIp]),
            Self::GfwBlacklistV1 => sets.push(RuleSet::GfwDomain),
            Self::DefaultProxy | Self::DefaultDirect => {}
        }
        sets
    }

    pub(crate) fn match_target(self) -> &'static str {
        match self {
            Self::DefaultProxy | Self::CnWhitelistV1 => "PROXY",
            Self::DefaultDirect | Self::GfwBlacklistV1 => "DIRECT",
        }
    }
}

impl fmt::Display for PolicyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DefaultProxy => "default-proxy",
            Self::DefaultDirect => "default-direct",
            Self::CnWhitelistV1 => "cn-whitelist-v1",
            Self::GfwBlacklistV1 => "gfw-blacklist-v1",
        })
    }
}

impl FromStr for PolicyName {
    type Err = anyhow::Error;
    fn from_str(value: &str) -> Result<Self> {
        Ok(match value {
            "default-proxy" => Self::DefaultProxy,
            "default-direct" => Self::DefaultDirect,
            "cn-whitelist-v1" => Self::CnWhitelistV1,
            "gfw-blacklist-v1" => Self::GfwBlacklistV1,
            _ => bail!("unknown routing policy"),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
    IpCidr,
    IpCidr6,
}

impl RuleKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "DOMAIN",
            Self::DomainSuffix => "DOMAIN-SUFFIX",
            Self::DomainKeyword => "DOMAIN-KEYWORD",
            Self::IpCidr => "IP-CIDR",
            Self::IpCidr6 => "IP-CIDR6",
        }
    }

    fn normalize(self, value: &str) -> Result<String> {
        let value = value.trim();
        match self {
            Self::Domain | Self::DomainSuffix => {
                ensure!(valid_domain(value), "invalid domain rule value");
                Ok(value.trim_end_matches('.').to_ascii_lowercase())
            }
            Self::DomainKeyword => {
                ensure!(
                    !value.is_empty() && value.len() <= 253 && value.bytes().all(domain_byte),
                    "invalid domain keyword"
                );
                Ok(value.to_ascii_lowercase())
            }
            Self::IpCidr | Self::IpCidr6 => {
                let net: IpNet = value.parse().context("invalid CIDR rule")?;
                ensure!(
                    matches!(
                        (self, net),
                        (Self::IpCidr, IpNet::V4(_)) | (Self::IpCidr6, IpNet::V6(_))
                    ),
                    "CIDR must match the declared address family"
                );
                Ok(net.trunc().to_string())
            }
        }
    }
}

fn domain_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')
}

pub(crate) fn valid_domain(value: &str) -> bool {
    let value = value.strip_suffix('.').unwrap_or(value);
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(domain_byte)
        })
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Reject,
    ForceDirect,
    ForceProxy,
}

impl RuleAction {
    pub(crate) fn target(self) -> &'static str {
        match self {
            Self::Reject => "REJECT",
            Self::ForceDirect => "DIRECT",
            Self::ForceProxy => "PROXY",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Override {
    pub kind: RuleKind,
    pub value: String,
    pub action: RuleAction,
}

impl Override {
    pub(crate) fn render(&self) -> String {
        self.render_with_proxy("PROXY")
    }

    pub(crate) fn render_with_proxy(&self, proxy_group: &str) -> String {
        let target = match self.action {
            RuleAction::Reject => "REJECT",
            RuleAction::ForceDirect => "DIRECT",
            RuleAction::ForceProxy => proxy_group,
        };
        format!("{},{},{}", self.kind.as_str(), self.value, target)
    }

    pub fn parse(source: &str) -> Result<Self> {
        let mut fields = source.split(',').map(str::trim);
        let kind = match fields.next() {
            Some("DOMAIN") => RuleKind::Domain,
            Some("DOMAIN-SUFFIX") => RuleKind::DomainSuffix,
            Some("DOMAIN-KEYWORD") => RuleKind::DomainKeyword,
            Some("IP-CIDR") => RuleKind::IpCidr,
            Some("IP-CIDR6") => RuleKind::IpCidr6,
            _ => bail!("unsupported routing rule kind"),
        };
        let value = kind.normalize(fields.next().context("missing routing rule value")?)?;
        let action = match fields.next() {
            Some("REJECT") => RuleAction::Reject,
            Some("FORCE_DIRECT") => RuleAction::ForceDirect,
            Some("FORCE_PROXY") => RuleAction::ForceProxy,
            _ => bail!("unsupported routing rule action"),
        };
        ensure!(fields.next().is_none(), "too many routing rule fields");
        Ok(Self {
            kind,
            value,
            action,
        })
    }
}

impl FromStr for Override {
    type Err = anyhow::Error;
    fn from_str(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}

/// Normalize and deduplicate payloads before persistence or rendering. Sorting is stable so
/// the operator's order within each action is retained.
pub fn normalize_overrides(overrides: &[Override]) -> Result<Vec<Override>> {
    ensure!(overrides.len() <= 1024, "too many custom rules");
    let mut seen = BTreeMap::new();
    let mut normalized = Vec::new();
    for entry in overrides {
        let value = entry.kind.normalize(&entry.value)?;
        match seen.insert((entry.kind, value.clone()), entry.action) {
            Some(action) if action != entry.action => bail!("conflicting custom rules"),
            Some(_) => continue,
            None => normalized.push(Override {
                kind: entry.kind,
                value,
                action: entry.action,
            }),
        }
    }
    normalized.sort_by_key(|entry| entry.action);
    Ok(normalized)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GroupKind {
    Select,
    Fallback,
    UrlTest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupSpec {
    pub name: String,
    pub kind: GroupKind,
    pub endpoints: Vec<Scope>,
}

impl FromStr for GroupSpec {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (name, parameters) = value
            .split_once('=')
            .context("group must be NAME=TYPE or NAME=TYPE@PAIR/ENDPOINT[+PAIR/ENDPOINT]")?;
        let (kind, selection) = parameters.split_once('@').unwrap_or((parameters, ""));
        let kind = match kind {
            "select" => GroupKind::Select,
            "fallback" => GroupKind::Fallback,
            "url-test" => GroupKind::UrlTest,
            _ => bail!("group type must be select, fallback or url-test"),
        };
        let endpoints = if selection.is_empty() {
            Vec::new()
        } else {
            selection
                .split('+')
                .map(str::parse)
                .collect::<Result<Vec<_>>>()?
        };
        Ok(Self {
            name: name.to_owned(),
            kind,
            endpoints,
        })
    }
}

pub fn validate_groups(groups: &[GroupSpec], scope: &[Scope]) -> Result<()> {
    ensure!(
        groups.len() <= 16,
        "a subscription allows up to 16 custom groups"
    );
    let mut names = BTreeSet::new();
    for group in groups {
        let key = group.name.to_ascii_uppercase();
        ensure!(
            (1..=32).contains(&group.name.len())
                && group.name.trim() == group.name
                && group
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b' '))
                && !matches!(
                    key.as_str(),
                    "PROXY"
                        | "DIRECT"
                        | "REJECT"
                        | "REJECT-DROP"
                        | "GLOBAL"
                        | "PASS"
                        | "COMPATIBLE"
                        | "FTL-FALLBACK"
                )
                && names.insert(key),
            "invalid, reserved or repeated proxy group name"
        );
        ensure!(
            group.endpoints.len() <= 512 && group.endpoints.iter().all(|item| scope.contains(item)),
            "proxy group endpoints must be within the subscription scope"
        );
    }
    Ok(())
}

pub struct Node {
    pub pair_id: Uuid,
    pub endpoint: Endpoint,
    pub credential: ProxyCredential,
}

pub struct Profile<'a> {
    pub hub_id: Uuid,
    pub subscription_id: Uuid,
    pub origin: &'a Url,
    pub token: &'a Secret,
    pub policy: PolicyName,
    pub routing_mode: RoutingMode,
    pub group_naming_preset: GroupNamingPreset,
    pub overrides: &'a [Override],
    pub groups: &'a [GroupSpec],
    pub nodes: &'a [Node],
    pub fallback_probe: Option<&'a Url>,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct Config<'a> {
    mode: &'static str,
    allow_lan: bool,
    proxies: Vec<Proxy<'a>>,
    proxy_groups: Vec<ProxyGroup<'a>>,
    rule_providers: BTreeMap<&'static str, Provider>,
    rules: Vec<String>,
}

#[derive(Serialize)]
#[serde(
    tag = "type",
    rename_all = "lowercase",
    rename_all_fields = "kebab-case"
)]
enum Proxy<'a> {
    Hysteria2 {
        name: String,
        server: &'a str,
        port: u16,
        password: &'a Secret,
        sni: &'a str,
        skip_cert_verify: bool,
    },
    Vless {
        name: String,
        server: &'a str,
        port: u16,
        uuid: Uuid,
        tls: bool,
        servername: &'a str,
        network: &'static str,
        flow: &'static str,
        client_fingerprint: &'static str,
        reality_opts: Reality<'a>,
        skip_cert_verify: bool,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct Reality<'a> {
    public_key: &'a str,
    short_id: &'a str,
    support_x25519mlkem768: bool,
}

#[derive(Serialize)]
#[serde(
    tag = "type",
    rename_all = "lowercase",
    rename_all_fields = "kebab-case"
)]
enum ProxyGroup<'a> {
    Select {
        name: &'a str,
        proxies: Vec<String>,
    },
    Fallback {
        name: &'a str,
        proxies: Vec<String>,
        url: &'a str,
        interval: u32,
    },
    #[serde(rename = "url-test")]
    UrlTest {
        name: &'a str,
        proxies: Vec<String>,
        url: &'a str,
        interval: u32,
        tolerance: u32,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct Provider {
    #[serde(rename = "type")]
    kind: &'static str,
    format: &'static str,
    behavior: &'static str,
    url: String,
    path: String,
    interval: u32,
    proxy: &'static str,
    size_limit: usize,
}

fn client_host(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok() || valid_domain(value)
}

fn validate_endpoint_display(node: &Node) -> Result<&str> {
    let endpoint = &node.endpoint;
    ensure!(
        endpoint.advertise_port != 0 && client_host(&endpoint.advertise_host),
        "invalid advertised endpoint"
    );
    let display = endpoint.display_name.trim();
    ensure!(
        !display.is_empty()
            && display.chars().count() <= 100
            && !display.chars().any(char::is_control),
        "invalid endpoint display name"
    );
    Ok(display)
}

fn endpoint_proxy<'a>(node: &'a Node, name: String) -> Result<(String, Proxy<'a>)> {
    let endpoint = &node.endpoint;
    let _ = validate_endpoint_display(node)?;
    let server = &endpoint.advertise_host;
    let port = endpoint.advertise_port;
    let proxy = match (&endpoint.parameters, &node.credential) {
        (ClientParameters::Hysteria2 { server_name }, ProxyCredential::Hysteria2 { password }) => {
            ensure!(
                client_host(server_name)
                    && !password.0.is_empty()
                    && password.0.len() <= 256
                    && !password.0.chars().any(char::is_control),
                "invalid Hysteria2 parameters"
            );
            Proxy::Hysteria2 {
                name: name.clone(),
                server,
                port,
                password,
                sni: server_name,
                skip_cert_verify: false,
            }
        }
        (
            ClientParameters::VlessReality {
                server_name,
                public_key,
                short_id,
            },
            ProxyCredential::VlessReality { uuid },
        ) => {
            ensure!(
                !uuid.is_nil()
                    && valid_domain(server_name)
                    && public_key.len() == 43
                    && public_key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    && !short_id.is_empty()
                    && short_id.len() <= 16
                    && short_id.len().is_multiple_of(2)
                    && short_id.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid REALITY parameters"
            );
            Proxy::Vless {
                name: name.clone(),
                server,
                port,
                uuid: *uuid,
                tls: true,
                servername: server_name,
                network: "tcp",
                flow: "xtls-rprx-vision",
                client_fingerprint: "chrome",
                reality_opts: Reality {
                    public_key,
                    short_id,
                    support_x25519mlkem768: true,
                },
                skip_cert_verify: false,
            }
        }
        _ => bail!("endpoint and credential protocols differ"),
    };
    Ok((name, proxy))
}

fn https_url(value: &Url) -> bool {
    value.scheme() == "https"
        && value.host().is_some()
        && value.username().is_empty()
        && value.password().is_none()
        && value.fragment().is_none()
        && value.query().is_none()
}

pub(crate) fn provider_target(set: RuleSet) -> &'static str {
    if set == RuleSet::GfwDomain {
        "PROXY"
    } else {
        "DIRECT"
    }
}

pub fn render(profile: Profile<'_>) -> Result<String> {
    ensure!(
        https_url(profile.origin) && profile.origin.path() == "/",
        "invalid HTTPS subscription origin"
    );
    ensure!(
        (32..=128).contains(&profile.token.0.len())
            && profile
                .token
                .0
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
        "invalid subscription token"
    );
    ensure!(profile.nodes.len() <= 512, "too many subscriber endpoints");
    let gn = if profile.routing_mode == RoutingMode::ClientManaged {
        profile.group_naming_preset.names()
    } else {
        GroupNamingPreset::MinimalEn.names()
    };
    let reserved_exact: BTreeSet<&str> =
        BTreeSet::from([gn.proxy, gn.final_group, gn.gfw, gn.cn, gn.fallback]);
    let reserved_upper: BTreeSet<String> = [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "GLOBAL",
        "PASS",
        "COMPATIBLE",
        "PROXY",
        "FINAL",
        "GFW",
        "CN",
        "FTL-FALLBACK",
        gn.proxy,
        gn.final_group,
        gn.gfw,
        gn.cn,
        gn.fallback,
    ]
    .into_iter()
    .map(str::to_ascii_uppercase)
    .collect();

    let mut ready_nodes = Vec::new();
    let mut display_counts = BTreeMap::<&str, usize>::new();
    let mut seen = BTreeSet::new();
    for node in profile.nodes {
        if !node.endpoint.enabled || node.endpoint.health != EndpointHealth::Ready {
            continue;
        }
        ensure!(
            seen.insert((node.pair_id, node.endpoint.endpoint_id)),
            "duplicate subscriber endpoint"
        );
        let display = validate_endpoint_display(node)?;
        *display_counts.entry(display).or_insert(0) += 1;
        ready_nodes.push((node, display));
    }

    let mut proxies = Vec::new();
    let mut names = Vec::new();
    let mut used_names = BTreeSet::<String>::new();
    let mut next_ordinal = BTreeMap::<&str, usize>::new();
    let mut scoped_names = BTreeMap::<Scope, String>::new();
    for (node, display) in ready_nodes {
        let is_reserved = reserved_exact.contains(display)
            || reserved_upper.contains(&display.to_ascii_uppercase());
        let chosen = if display_counts.get(display).copied().unwrap_or(0) == 1
            && !is_reserved
            && !used_names.contains(display)
        {
            display.to_owned()
        } else {
            let counter = next_ordinal.entry(display).or_insert(0);
            loop {
                *counter += 1;
                let candidate = format!("{display} #{}", *counter);
                if !reserved_exact.contains(candidate.as_str())
                    && !reserved_upper.contains(&candidate.to_ascii_uppercase())
                    && !used_names.contains(&candidate)
                {
                    break candidate;
                }
            }
        };
        used_names.insert(chosen.clone());
        let (name, proxy) = endpoint_proxy(node, chosen)?;
        scoped_names.insert(
            Scope {
                pair: node.pair_id,
                endpoint: node.endpoint.endpoint_id,
            },
            name.clone(),
        );
        names.push(name);
        proxies.push(proxy);
    }
    ensure!(
        !names.is_empty(),
        "no active proxy endpoints for this subscription"
    );
    let mut proxy_groups = Vec::new();
    let mut selectable = names.clone();
    if let Some(probe) = profile.fallback_probe {
        ensure!(https_url(probe), "invalid HTTPS fallback probe URL");
        selectable.push(gn.fallback.into());
        proxy_groups.push(ProxyGroup::Fallback {
            name: gn.fallback,
            proxies: names.clone(),
            url: probe.as_str(),
            interval: 300,
        });
    }
    for group in profile.groups {
        let proxies = if group.endpoints.is_empty() {
            names.clone()
        } else {
            group
                .endpoints
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .iter()
                .filter_map(|key| scoped_names.get(key).cloned())
                .collect()
        };
        if proxies.is_empty() {
            continue;
        }
        let name = group.name.as_str();
        ensure!(
            !names.iter().any(|candidate| candidate == name),
            "proxy group name conflicts with an endpoint"
        );
        let probe = || {
            profile
                .fallback_probe
                .map(Url::as_str)
                .context("automatic groups need a controlled HTTPS probe")
        };
        let rendered = match group.kind {
            GroupKind::Select => ProxyGroup::Select { name, proxies },
            GroupKind::Fallback => ProxyGroup::Fallback {
                name,
                proxies,
                url: probe()?,
                interval: 300,
            },
            GroupKind::UrlTest => ProxyGroup::UrlTest {
                name,
                proxies,
                url: probe()?,
                interval: 300,
                tolerance: 80,
            },
        };
        selectable.push(name.to_owned());
        proxy_groups.push(rendered);
    }

    let overrides = normalize_overrides(profile.overrides)?;
    let mut rule_providers = BTreeMap::new();
    let mut rules: Vec<String>;

    if profile.routing_mode == RoutingMode::ClientManaged {
        let final_proxies = match profile.policy {
            PolicyName::DefaultProxy | PolicyName::CnWhitelistV1 => {
                vec![gn.proxy.to_owned(), "DIRECT".to_owned()]
            }
            PolicyName::DefaultDirect | PolicyName::GfwBlacklistV1 => {
                vec!["DIRECT".to_owned(), gn.proxy.to_owned()]
            }
        };
        let gfw_proxies = match profile.policy {
            PolicyName::DefaultDirect => vec!["DIRECT".to_owned(), gn.proxy.to_owned()],
            _ => vec![gn.proxy.to_owned(), "DIRECT".to_owned()],
        };
        let cn_proxies = match profile.policy {
            PolicyName::DefaultProxy => vec![gn.proxy.to_owned(), "DIRECT".to_owned()],
            _ => vec!["DIRECT".to_owned(), gn.proxy.to_owned()],
        };
        let mut ordered = vec![
            ProxyGroup::Select {
                name: gn.proxy,
                proxies: selectable,
            },
            ProxyGroup::Select {
                name: gn.final_group,
                proxies: final_proxies,
            },
            ProxyGroup::Select {
                name: gn.gfw,
                proxies: gfw_proxies,
            },
            ProxyGroup::Select {
                name: gn.cn,
                proxies: cn_proxies,
            },
        ];
        ordered.extend(proxy_groups);
        proxy_groups = ordered;

        rules = overrides
            .iter()
            .map(|o| o.render_with_proxy(gn.proxy))
            .collect();
        let sets = [
            (RuleSet::PrivateDomain, "DIRECT"),
            (RuleSet::PrivateIp, "DIRECT"),
            (RuleSet::GfwDomain, gn.gfw),
            (RuleSet::CnDomain, gn.cn),
            (RuleSet::CnIp, gn.cn),
        ];
        for (set, target) in sets {
            let mut url = profile.origin.clone();
            url.set_path(&format!("/s/{}/rules/{}", profile.token.0, set.as_str()));
            let provider = Provider {
                kind: "http",
                format: "mrs",
                behavior: set.behavior(),
                url: url.into(),
                path: format!(
                    "./rules/{}/{}/{}.mrs",
                    profile.hub_id,
                    profile.subscription_id,
                    set.as_str()
                ),
                interval: 3600,
                proxy: "DIRECT",
                size_limit: MAX_COMPRESSED_BYTES,
            };
            rule_providers.insert(set.as_str(), provider);
            rules.push(format!("RULE-SET,{},{target}", set.as_str()));
        }
        rules.push(format!("MATCH,{}", gn.final_group));
    } else {
        proxy_groups.insert(
            0,
            ProxyGroup::Select {
                name: "PROXY",
                proxies: selectable,
            },
        );
        rules = overrides.iter().map(Override::render).collect();
        for set in profile.policy.providers() {
            let mut url = profile.origin.clone();
            url.set_path(&format!("/s/{}/rules/{}", profile.token.0, set.as_str()));
            let provider = Provider {
                kind: "http",
                format: "mrs",
                behavior: set.behavior(),
                url: url.into(),
                path: format!(
                    "./rules/{}/{}/{}.mrs",
                    profile.hub_id,
                    profile.subscription_id,
                    set.as_str()
                ),
                interval: 3600,
                proxy: "DIRECT",
                size_limit: MAX_COMPRESSED_BYTES,
            };
            rule_providers.insert(set.as_str(), provider);
            let target = provider_target(set);
            rules.push(format!("RULE-SET,{},{target}", set.as_str()));
        }
        rules.push(format!("MATCH,{}", profile.policy.match_target()));
    }
    serde_yaml::to_string(&Config {
        mode: "rule",
        allow_lan: false,
        proxies,
        proxy_groups,
        rule_providers,
        rules,
    })
    .context("encode Mihomo profile")
}

#[cfg(test)]
#[path = "policy/tests.rs"]
mod tests;
