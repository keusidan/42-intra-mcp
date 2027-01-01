//! TLS configuration enforcing TLS 1.3 and ML-KEM-768 hybrid key exchange (`X25519MLKEM768`).

use std::sync::Arc;

use anyhow::Context as _;
use rustls::crypto::CryptoProvider;

/// Build a `rustls` crypto provider restricted to TLS 1.3 cipher suites and `X25519MLKEM768`.
pub fn mlkem_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider
        .cipher_suites
        .retain(|suite| suite.version() == &rustls::version::TLS13);
    Arc::new(provider)
}

/// Build a `rustls::ClientConfig` using the OS verifier, TLS 1.3 minimum, and `X25519MLKEM768`.
pub fn mlkem_client_config() -> anyhow::Result<rustls::ClientConfig> {
    let provider = mlkem_crypto_provider();
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())
        .context("failed to initialize platform TLS verifier")?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("failed to configure TLS 1.3")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use rustls::{
        ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
        ServerConnection,
    };
    use std::process::Command;

    fn generate_test_ca_and_leaf() -> (
        CertificateDer<'static>,
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
    ) {
        let dir =
            std::env::temp_dir().join(format!("ft-intra-mcp-tls-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let ca_cert_path = dir.join("ca.crt");
        let ca_key_path = dir.join("ca.key");
        let leaf_csr_path = dir.join("leaf.csr");
        let leaf_cert_path = dir.join("leaf.crt");
        let leaf_key_path = dir.join("leaf.key");
        let ext_path = dir.join("leaf.ext");
        std::fs::write(
            &ext_path,
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
        )
        .unwrap();
        let out = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-subj",
                "/CN=Test CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign",
                "-days",
                "1",
                "-keyout",
            ])
            .arg(&ca_key_path)
            .arg("-out")
            .arg(&ca_cert_path)
            .output()
            .expect("openssl req ca failed");
        assert!(
            out.status.success(),
            "openssl req ca failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = Command::new("openssl")
            .args([
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-keyout",
            ])
            .arg(&leaf_key_path)
            .arg("-out")
            .arg(&leaf_csr_path)
            .output()
            .expect("openssl req leaf failed");
        assert!(
            out.status.success(),
            "openssl req leaf failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = Command::new("openssl")
            .args(["x509", "-req", "-CAcreateserial", "-days", "1", "-in"])
            .arg(&leaf_csr_path)
            .arg("-CA")
            .arg(&ca_cert_path)
            .arg("-CAkey")
            .arg(&ca_key_path)
            .arg("-extfile")
            .arg(&ext_path)
            .arg("-out")
            .arg(&leaf_cert_path)
            .output()
            .expect("openssl x509 sign failed");
        assert!(
            out.status.success(),
            "openssl x509 sign failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let ca_pem = std::fs::read(&ca_cert_path).unwrap();
        let cert_pem = std::fs::read(&leaf_cert_path).unwrap();
        let key_pem = std::fs::read(&leaf_key_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let ca_cert = CertificateDer::from_pem_slice(&ca_pem).unwrap();
        let certs = CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();
        (ca_cert, certs, key)
    }

    fn drive_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), rustls::Error> {
        let mut buf = Vec::new();
        while client.is_handshaking() || server.is_handshaking() {
            buf.clear();
            client.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                let mut slice = buf.as_slice();
                while !slice.is_empty() {
                    if server.read_tls(&mut slice).unwrap() == 0 {
                        break;
                    }
                }
                server.process_new_packets()?;
            }

            buf.clear();
            server.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                let mut slice = buf.as_slice();
                while !slice.is_empty() {
                    if client.read_tls(&mut slice).unwrap() == 0 {
                        break;
                    }
                }
                client.process_new_packets()?;
            }
        }
        Ok(())
    }

    fn test_client_config(cert: CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        Arc::new(
            rustls::ClientConfig::builder_with_provider(mlkem_crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    #[test]
    fn builds_platform_mlkem_client_config() {
        let cfg = mlkem_client_config().expect("platform ML-KEM client config should build");
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn handshake_accepts_x25519mlkem768_and_rejects_classical_and_tls12() {
        let (ca_cert, certs, key) = generate_test_ca_and_leaf();
        let client_cfg = test_client_config(ca_cert);

        // 1. TLS 1.3 + X25519MLKEM768 succeeds.
        let mut mlkem_srv_provider = rustls::crypto::aws_lc_rs::default_provider();
        mlkem_srv_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        let mlkem_srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(mlkem_srv_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs.clone(), key.clone_key())
                .unwrap(),
        );
        let mut client = ClientConnection::new(
            client_cfg.clone(),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(mlkem_srv_cfg).unwrap();
        drive_handshake(&mut client, &mut server).expect("ML-KEM-768 handshake should succeed");
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768
        );

        // 2. TLS 1.3 + classical X25519 only fails.
        let mut x25519_srv_provider = rustls::crypto::aws_lc_rs::default_provider();
        x25519_srv_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let x25519_srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(x25519_srv_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs.clone(), key.clone_key())
                .unwrap(),
        );
        let mut client = ClientConnection::new(
            client_cfg.clone(),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(x25519_srv_cfg).unwrap();
        assert!(
            drive_handshake(&mut client, &mut server).is_err(),
            "classical X25519-only server must be rejected"
        );

        // 3. TLS 1.2 fails.
        let tls12_srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
        );
        let mut client =
            ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut server = ServerConnection::new(tls12_srv_cfg).unwrap();
        assert!(
            drive_handshake(&mut client, &mut server).is_err(),
            "TLS 1.2 server must be rejected"
        );
    }
}
