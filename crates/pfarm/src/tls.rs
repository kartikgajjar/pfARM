//! Self-signed certificate: made on first start, reused afterwards.

use std::path::Path;
use std::sync::Arc;

use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{crypto::ring, ServerConfig};

const CERT_FILE: &str = "cert.pem";
const KEY_FILE: &str = "key.pem";

pub struct Identity {
    pub cert_pem: String,
    pub key_pem: String,
}

/// Loads `cert.pem` and `key.pem` from `dir`, or generates and stores them.
/// `names` are the subject alternative names (DNS names or IP addresses).
pub fn load_or_create(dir: &Path, names: &[String]) -> Result<Identity, String> {
    let cert_path = dir.join(CERT_FILE);
    let key_path = dir.join(KEY_FILE);
    if let (Ok(cert_pem), Ok(key_pem)) = (
        std::fs::read_to_string(&cert_path),
        std::fs::read_to_string(&key_path),
    ) {
        return Ok(Identity { cert_pem, key_pem });
    }
    let certified = rcgen::generate_simple_self_signed(names.to_vec())
        .map_err(|e| format!("cannot generate certificate: {e}"))?;
    let identity = Identity {
        cert_pem: certified.cert.pem(),
        key_pem: certified.signing_key.serialize_pem(),
    };
    let err = |p: &Path, e: std::io::Error| format!("cannot write {}: {e}", p.display());
    std::fs::create_dir_all(dir).map_err(|e| err(dir, e))?;
    write_private(&key_path, &identity.key_pem).map_err(|e| err(&key_path, e))?;
    std::fs::write(&cert_path, &identity.cert_pem).map_err(|e| err(&cert_path, e))?;
    Ok(identity)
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
