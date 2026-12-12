//! Self-signed certificate: made on first start, reused afterwards.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use time::{Duration, OffsetDateTime};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{crypto::ring, ServerConfig};
use x509_parser::extensions::GeneralName;

const CERT_FILE: &str = "cert.pem";
const KEY_FILE: &str = "key.pem";

pub struct Identity {
    pub cert_pem: String,
    pub key_pem: String,
}

const DAY: i64 = 86_400;
/// Apple limits the validity of a TLS server certificate to 398 days.
const MAX_VALID_DAYS: i64 = 398;
const LIFETIME_DAYS: i64 = 397;
const RENEW_BEFORE_DAYS: i64 = 30;
const HOSTNAME_FILE: &str = "/proc/sys/kernel/hostname";

/// The names the certificate must carry: the listen address (when it is a real address),
/// `localhost`, and the router hostname with `<hostname>.local`.
pub fn wanted_names(listen: IpAddr, hostname: Option<&str>) -> Vec<String> {
    let mut names = Vec::new();
    if !listen.is_unspecified() {
        names.push(listen.to_string());
    }
    names.push("localhost".to_string());
    if let Some(host) = hostname.map(|h| h.trim().to_ascii_lowercase()) {
        if !host.is_empty() && host != "localhost" {
            names.push(host.clone());
            if !host.ends_with(".local") {
                names.push(format!("{host}.local"));
            }
        }
    }
    names
}

/// The names for this router: reads the hostname from `/proc/sys/kernel/hostname` when present.
pub fn router_names(listen: IpAddr) -> Vec<String> {
    let host = std::fs::read_to_string(HOSTNAME_FILE).ok();
    wanted_names(listen, host.as_deref())
}

/// Loads `cert.pem` and `key.pem` from `dir`, or generates and stores them. An existing
/// certificate is replaced (with a new key) when it expires within 30 days, is valid for more
/// than 398 days, lacks serverAuth, or its names differ from `names`.
/// `names` are the subject alternative names (DNS names or IP addresses).
pub fn load_or_create(dir: &Path, names: &[String]) -> Result<Identity, String> {
    load_or_create_at(dir, names, OffsetDateTime::now_utc())
}

fn load_or_create_at(
    dir: &Path,
    names: &[String],
    now: OffsetDateTime,
) -> Result<Identity, String> {
    let cert_path = dir.join(CERT_FILE);
    let key_path = dir.join(KEY_FILE);
    if let (Ok(cert_pem), Ok(key_pem)) = (
        std::fs::read_to_string(&cert_path),
        std::fs::read_to_string(&key_path),
    ) {
        if usable(&cert_pem, names, now.unix_timestamp()) {
            return Ok(Identity { cert_pem, key_pem });
        }
    }
    let identity = generate(names, now)?;
    let err = |p: &Path, e: std::io::Error| format!("cannot write {}: {e}", p.display());
    std::fs::create_dir_all(dir).map_err(|e| err(dir, e))?;
    write_private(&key_path, &identity.key_pem).map_err(|e| err(&key_path, e))?;
    std::fs::write(&cert_path, &identity.cert_pem).map_err(|e| err(&cert_path, e))?;
    Ok(identity)
}

fn generate(names: &[String], now: OffsetDateTime) -> Result<Identity, String> {
    let fail = |e: rcgen::Error| format!("cannot generate certificate: {e}");
    let mut params = CertificateParams::new(names.to_vec()).map_err(fail)?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, "pfArm");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(LIFETIME_DAYS);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(fail)?;
    let cert = params.self_signed(&key).map_err(fail)?;
    Ok(Identity {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    })
}

/// True when the stored certificate can stay: parses, valid long enough but not too long,
/// has serverAuth, and carries exactly the wanted names.
fn usable(cert_pem: &str, names: &[String], now: i64) -> bool {
    let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()) else {
        return false;
    };
    let Ok(cert) = pem.parse_x509() else {
        return false;
    };
    let validity = cert.validity();
    let (from, to) = (
        validity.not_before.timestamp(),
        validity.not_after.timestamp(),
    );
    if to - now < RENEW_BEFORE_DAYS * DAY || to - from > MAX_VALID_DAYS * DAY {
        return false;
    }
    match cert.extended_key_usage() {
        Ok(Some(eku)) if eku.value.server_auth => {}
        _ => return false,
    }
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return false;
    };
    let have: BTreeSet<String> = san
        .value
        .general_names
        .iter()
        .filter_map(|n| match n {
            GeneralName::DNSName(d) => Some(d.to_ascii_lowercase()),
            GeneralName::IPAddress(b) => ip_from_bytes(b).map(|ip| ip.to_string()),
            _ => None,
        })
        .collect();
    let want: BTreeSet<String> = names
        .iter()
        .map(|n| match n.parse::<IpAddr>() {
            Ok(ip) => ip.to_string(),
            Err(_) => n.to_ascii_lowercase(),
        })
        .collect();
    have == want
}

fn ip_from_bytes(b: &[u8]) -> Option<IpAddr> {
    if let Ok(v4) = <[u8; 4]>::try_from(b) {
        Some(IpAddr::from(v4))
    } else {
        <[u8; 16]>::try_from(b).ok().map(IpAddr::from)
    }
}

fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(text.as_bytes())
}

/// Builds the rustls server configuration (ring provider, no client auth).
// rustls 0.23.48 deprecates the ring provider only for lacking post-quantum key exchange; the
// docs name no ring replacement (the PQ providers need aws-lc, which needs cmake: brief forbids).
pub fn server_config(identity: &Identity) -> Result<Arc<ServerConfig>, String> {
    let certs = CertificateDer::pem_slice_iter(identity.cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("bad certificate file: {e}"))?;
    let key = PrivateKeyDer::from_pem_slice(identity.key_pem.as_bytes())
        .map_err(|e| format!("bad key file: {e}"))?;
    // The one deprecated call: see the note above the function.
    #[allow(deprecated)]
    let provider = ring::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("tls: {e}"))?;
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names() -> Vec<String> {
        vec!["localhost".into(), "192.0.2.1".into()]
    }

    #[test]
    fn generate_then_reuse_returns_same_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let first = load_or_create(&state, &names()).unwrap();
        assert!(first.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(state.join(CERT_FILE).exists() && state.join(KEY_FILE).exists());
        let second = load_or_create(&state, &names()).unwrap();
        assert_eq!(first.cert_pem, second.cert_pem);
        assert_eq!(first.key_pem, second.key_pem);
    }

    #[test]
    fn identity_builds_a_server_config() {
        let dir = tempfile::tempdir().unwrap();
        let id = load_or_create(dir.path(), &names()).unwrap();
        server_config(&id).unwrap();
    }

    fn parsed(pem: &str) -> Vec<u8> {
        x509_parser::pem::parse_x509_pem(pem.as_bytes())
            .unwrap()
            .1
            .contents
    }

    /// Stores a certificate with the given properties and returns its PEM.
    fn store(dir: &Path, names: &[String], from: i64, to: i64, server_auth: bool) -> String {
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::new(names.to_vec()).unwrap();
        params.not_before = now + Duration::days(from);
        params.not_after = now + Duration::days(to);
        if server_auth {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        }
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        std::fs::write(dir.join(CERT_FILE), &pem).unwrap();
        std::fs::write(dir.join(KEY_FILE), key.serialize_pem()).unwrap();
        pem
    }

    fn replaced(from: i64, to: i64, server_auth: bool, stored: &[String]) -> bool {
        let dir = tempfile::tempdir().unwrap();
        let old = store(dir.path(), stored, from, to, server_auth);
        load_or_create(dir.path(), &names()).unwrap().cert_pem != old
    }

    #[test]
    fn generated_certificate_suits_apple() {
        let dir = tempfile::tempdir().unwrap();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let id = load_or_create(dir.path(), &names()).unwrap();
        let der = parsed(&id.cert_pem);
        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
        let cn = cert.subject().iter_common_name().next().unwrap();
        assert_eq!(cn.as_str().unwrap(), "pfArm");
        assert!(
            cert.extended_key_usage()
                .unwrap()
                .unwrap()
                .value
                .server_auth
        );
        let v = cert.validity();
        assert!((v.not_before.timestamp() - (now - DAY)).abs() < 10);
        assert!(v.not_after.timestamp() - now <= 397 * DAY + 10);
        assert!(v.not_after.timestamp() - now > 396 * DAY);
        assert_eq!(
            cert.signature_algorithm.algorithm,
            x509_parser::oid_registry::OID_SIG_ECDSA_WITH_SHA256
        );
        assert_eq!(
            cert.public_key().algorithm.algorithm,
            x509_parser::oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY
        );
        assert!(usable(&id.cert_pem, &names(), now));
    }

    #[test]
    fn names_are_ip_localhost_and_hostname() {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(
            wanted_names(ip, Some("host-a\n")),
            ["192.0.2.1", "localhost", "host-a", "host-a.local"]
        );
        assert_eq!(wanted_names(ip, None), ["192.0.2.1", "localhost"]);
        let any: IpAddr = "0.0.0.0".parse().unwrap();
        assert_eq!(wanted_names(any, Some("host-a")).len(), 3);
    }

    #[test]
    fn healthy_certificate_is_reused() {
        let dir = tempfile::tempdir().unwrap();
        let first = load_or_create(dir.path(), &names()).unwrap();
        let reordered = vec!["192.0.2.1".to_string(), "LOCALHOST".to_string()];
        let second = load_or_create(dir.path(), &reordered).unwrap();
        assert_eq!(first.cert_pem, second.cert_pem);
        assert_eq!(first.key_pem, second.key_pem);
        assert!(!replaced(-1, 300, true, &names()));
    }

    #[test]
    fn expiring_certificate_is_replaced() {
        assert!(replaced(-300, 29, true, &names()));
        assert!(!replaced(-300, 40, true, &names()));
    }

    #[test]
    fn too_long_certificate_is_replaced() {
        assert!(replaced(-1, 600, true, &names()));
    }

    #[test]
    fn certificate_without_server_auth_is_replaced() {
        assert!(replaced(-1, 300, false, &names()));
    }

    #[test]
    fn certificate_with_other_names_is_replaced() {
        assert!(replaced(-1, 300, true, &["localhost".to_string()]));
        let dir = tempfile::tempdir().unwrap();
        let old = store(dir.path(), &names(), -1, 300, true);
        let mut wanted = names();
        wanted.push("host-a.local".into());
        let fresh = load_or_create(dir.path(), &wanted).unwrap();
        assert_ne!(fresh.cert_pem, old);
        assert!(usable(
            &fresh.cert_pem,
            &wanted,
            OffsetDateTime::now_utc().unix_timestamp()
        ));
    }

    #[test]
    fn replacement_uses_a_new_key() {
        let dir = tempfile::tempdir().unwrap();
        store(dir.path(), &names(), -1, 5, true);
        let old_key = std::fs::read_to_string(dir.path().join(KEY_FILE)).unwrap();
        let id = load_or_create(dir.path(), &names()).unwrap();
        assert_ne!(id.key_pem, old_key);
        assert_eq!(
            std::fs::read_to_string(dir.path().join(KEY_FILE)).unwrap(),
            id.key_pem
        );
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        load_or_create(dir.path(), &names()).unwrap();
        let mode = std::fs::metadata(dir.path().join(KEY_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
