use anyhow::{Context, Result, ensure};
use reqwest::Url;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf, process::Stdio, sync::Arc, time::Duration};
use uuid::Uuid;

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
    pub fallback_probe: Option<String>,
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
        let origin = Url::parse(&input.origin).context("invalid HTTPS origin")?;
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
        Ok(Self {
            hub_id: Uuid::new_v4(),
            name,
            bind: input.bind,
            origin: origin.origin().ascii_serialization(),
            tls_cert: input
                .tls_cert
                .canonicalize()
                .context("resolve TLS certificate")?,
            tls_key: input.tls_key.canonicalize().context("resolve TLS key")?,
            tls_ca: input
                .tls_ca
                .map(std::fs::canonicalize)
                .transpose()
                .context("resolve trusted CA")?,
            lease_secs,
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
        let host_flag = if host.parse::<std::net::IpAddr>().is_ok() {
            "-verify_ip"
        } else {
            "-verify_hostname"
        };
        let mut openssl = tokio::process::Command::new("openssl");
        openssl.args(["verify", "-purpose", "sslserver", host_flag, host]);
        if let Some(ca) = &self.tls_ca {
            openssl.arg("-CAfile").arg(ca);
        }
        openssl
            .arg("-untrusted")
            .arg(&self.tls_cert)
            .arg(&self.tls_cert)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let status = tokio::time::timeout(Duration::from_secs(5), openssl.status())
            .await
            .context("certificate verification timed out")?
            .context("OpenSSL verify is required")?;
        ensure!(
            status.success(),
            "TLS chain, validity or origin hostname did not verify"
        );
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
