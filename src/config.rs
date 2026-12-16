use crate::policy::PolicyName;
use anyhow::{Context, Result, ensure};
use reqwest::Url;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

fn absolute_tls_file(path: &Path) -> Result<PathBuf> {
    ensure!(
        std::fs::metadata(path)?.is_file(),
        "expected a regular TLS file"
    );
    Ok(std::path::absolute(path)?)
}

pub struct InitArgs {
    pub name: String,
    pub bind: SocketAddr,
    pub origin: String,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    pub tls_ca: Option<PathBuf>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub hub_id: Uuid,
    pub name: String,
    pub bind: SocketAddr,
    pub origin: String,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    pub tls_ca: Option<PathBuf>,
    pub lease_secs: u64,
    #[serde(default)]
    pub default_policy: PolicyName,
    #[serde(default)]
    pub fallback_probe: Option<String>,
}

pub(crate) fn https_origin(value: &str) -> Result<Url> {
    let origin = Url::parse(value).context("invalid HTTPS origin")?;
    ensure!(
        origin.scheme() == "https"
            && origin.host().is_some()
            && origin.username().is_empty()
            && origin.password().is_none()
            && origin.path() == "/"
            && origin.query().is_none()
            && origin.fragment().is_none(),
        "use an HTTPS origin without a path, query, fragment or credentials"
    );
    Ok(origin)
}

impl Config {
    pub fn new(input: InitArgs, lease_secs: u64) -> Result<Self> {
        let name = input.name.trim().to_owned();
        ensure!(
            !name.is_empty() && name.chars().count() <= 48 && !name.chars().any(char::is_control),
            "Hub name must be 1 to 48 printable characters"
        );
        ensure!(input.bind.port() != 0, "bind port is required");
        ensure!(
            (5..=ftlnav_spec::DEFAULT_LEASE_SECS).contains(&lease_secs),
            "invalid authorization lease"
        );
        let origin = https_origin(&input.origin)?;
        Ok(Self {
            hub_id: Uuid::new_v4(),
            name,
            bind: input.bind,
            origin: origin.origin().ascii_serialization(),
            tls_cert: absolute_tls_file(&input.tls_cert).context("resolve TLS certificate")?,
            tls_key: absolute_tls_file(&input.tls_key).context("resolve TLS key")?,
            tls_ca: input
                .tls_ca
                .as_deref()
                .map(absolute_tls_file)
                .transpose()
                .context("resolve trusted CA")?,
            lease_secs,
            default_policy: PolicyName::default(),
            fallback_probe: None,
        })
    }

    pub fn set_fallback_probe(&mut self, value: Option<String>) -> Result<()> {
        if let Some(value) = value {
            let url = Url::parse(&value).context("invalid fallback probe URL")?;
            ensure!(
                url.scheme() == "https"
                    && url.host().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none(),
                "fallback probe needs a controlled HTTPS URL without credentials, query or fragment"
            );
            self.fallback_probe = Some(url.to_string());
        }
        Ok(())
    }

    pub async fn verify_identity(&self) -> Result<()> {
        let url = Url::parse(&self.origin)?;
        let host = url.host_str().context("origin has no host")?;
        let host = host.trim_matches(['[', ']']);
        ftlnav_ops::certificate::verify(
            &self.tls_cert,
            &self.tls_key,
            self.tls_ca.as_deref(),
            host,
        )
        .await?;
        self.tls()?;
        Ok(())
    }

    pub fn tls(&self) -> Result<Arc<rustls::ServerConfig>> {
        let certificates = CertificateDer::pem_file_iter(&self.tls_cert)
            .context("read TLS certificate chain")?
            .collect::<Result<Vec<_>, _>>()
            .context("decode TLS certificate chain")?;
        let key = PrivateKeyDer::from_pem_file(&self.tls_key).context("decode private TLS key")?;
        // Keep the server on the implementation selected by the locked ring feature.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certificates, key)
            .context("TLS certificate and key do not match")?;
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(server))
    }
}
