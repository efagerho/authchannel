//! Ephemeral Falcon identities, pinned by an out-of-band public-key exchange.

use std::{fmt, fs, io, path::Path, sync::Arc, time::Duration};

use pqcrypto_falcon::falconpadded512 as falcon;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error, SignatureAlgorithm, SignatureScheme,
    client::{
        Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
    sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey},
};

const FALCON_SCHEME: SignatureScheme = SignatureScheme::Unknown(0xfefe);
pub const ALPN: &[u8] = b"channelauth-ping/1";

pub struct Identity {
    public: falcon::PublicKey,
    credential: Arc<SingleCertAndKey>,
}

impl Identity {
    pub fn generate() -> Self {
        let (public, secret) = falcon::keypair();
        let body = certificate_body(&public);
        let signature = falcon::detached_sign(&body, &secret);
        let certificate = certificate(&body, &signature);
        let credential =
            CertifiedKey::new(vec![certificate], Arc::new(FalconKey(Arc::new(secret))));
        Self {
            public,
            credential: Arc::new(SingleCertAndKey::from(credential)),
        }
    }

    /// Publish only the public key. An existing pin indicates a stale or reused directory.
    pub fn publish(&self, path: &Path) -> io::Result<()> {
        use io::Write as _;
        let directory = path.parent().unwrap_or_else(|| Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        file.write_all(self.public.as_bytes())?;
        file.persist_noclobber(path).map_err(|error| {
            io::Error::new(
                error.error.kind(),
                format!("could not publish {}: {}", path.display(), error.error),
            )
        })?;
        Ok(())
    }

    pub fn server_config(&self, peer: PeerPin) -> crate::Result<quinn::ServerConfig> {
        let mut tls = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(Arc::new(peer))
            .with_cert_resolver(self.credential.clone());
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.ignore_client_order = true;
        tls.send_tls13_tickets = 0;
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        Ok(quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(tls)?,
        )))
    }

    pub fn client_config(&self, peer: PeerPin) -> crate::Result<quinn::ClientConfig> {
        let mut tls = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(peer))
            .with_client_cert_resolver(self.credential.clone());
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.resumption = Resumption::disabled();
        let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(5)));
        config.transport_config(Arc::new(transport));
        Ok(config)
    }
}

fn provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::MLKEM768];
    // rustls requires the QUIC Initial cipher in this list. The Falcon hooks
    // below reject the SHA-256 transcript if a peer tries to negotiate it.
    provider.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    Arc::new(provider)
}

fn require_sha384_transcript(message: &[u8]) -> Result<(), Error> {
    // TLS 1.3 CertificateVerify passes 64 spaces, the role-specific context,
    // a zero separator, and the transcript hash to the signature algorithm.
    const PREFIX_LEN: usize = 64 + b"TLS 1.3, server CertificateVerify\0".len();
    if message.len() != PREFIX_LEN + 48 {
        return Err(Error::General(
            "PQ QUIC requires the SHA-384 TLS transcript".into(),
        ));
    }
    Ok(())
}

#[derive(Clone)]
struct FalconKey(Arc<falcon::SecretKey>);

impl fmt::Debug for FalconKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FalconKey").finish_non_exhaustive()
    }
}

impl SigningKey for FalconKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&FALCON_SCHEME)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0xfe)
    }
}

impl Signer for FalconKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        require_sha384_transcript(message)?;
        Ok(falcon::detached_sign(message, &self.0).as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        FALCON_SCHEME
    }
}

#[derive(Debug)]
pub struct PeerPin(falcon::PublicKey);

impl PeerPin {
    pub async fn wait_for_file(path: &Path) -> io::Result<Self> {
        loop {
            match fs::read(path) {
                Ok(bytes) => {
                    return falcon::PublicKey::from_bytes(&bytes)
                        .map(Self)
                        .map_err(|error| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid Falcon pin {}: {error}", path.display()),
                            )
                        });
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn verify_certificate(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
    ) -> Result<(), Error> {
        let invalid =
            || Error::General("certificate does not match the pinned Falcon identity".into());
        if !chain.is_empty() || cert.len() < falcon::signature_bytes() {
            return Err(invalid());
        }
        let signature =
            falcon::DetachedSignature::from_bytes(&cert[cert.len() - falcon::signature_bytes()..])
                .map_err(|_| invalid())?;
        let body = certificate_body(&self.0);
        if certificate(&body, &signature).as_ref() != cert.as_ref() {
            return Err(invalid());
        }
        falcon::verify_detached_signature(&signature, &body, &self.0).map_err(|_| invalid())
    }

    fn verify_handshake(
        &self,
        message: &[u8],
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        require_sha384_transcript(message)?;
        if signed.scheme != FALCON_SCHEME || signed.signature().len() != falcon::signature_bytes() {
            return Err(Error::General(
                "expected padded Falcon-512 CertificateVerify".into(),
            ));
        }
        let signature = falcon::DetachedSignature::from_bytes(signed.signature())
            .map_err(|_| Error::General("invalid Falcon signature encoding".into()))?;
        falcon::verify_detached_signature(&signature, message, &self.0)
            .map_err(|_| Error::General("invalid Falcon CertificateVerify".into()))?;
        Ok(HandshakeSignatureValid::assertion())
    }
}

impl ServerCertVerifier for PeerPin {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.verify_certificate(cert, chain)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is disabled".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        _: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_handshake(message, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![FALCON_SCHEME]
    }
}

impl ClientCertVerifier for PeerPin {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.verify_certificate(cert, chain)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is disabled".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        _: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_handshake(message, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![FALCON_SCHEME]
    }
}

// Experimental Falcon-padded-512 OID, as in pqSlop.
const FALCON_ALGORITHM: &[u8] = &[0x30, 7, 0x06, 5, 0x2b, 0xce, 0x0f, 3, 6];
const NAME: &[u8] = &[
    0x30, 13, 0x31, 11, 0x30, 9, 0x06, 3, 0x55, 4, 3, 0x0c, 2, b'P', b'Q',
];

fn certificate_body(public: &falcon::PublicKey) -> Vec<u8> {
    let mut validity = der(0x17, b"260101000000Z");
    validity.extend(der(0x18, b"40960101000000Z"));
    let mut spki = FALCON_ALGORITHM.to_vec();
    spki.extend(bit_string(public.as_bytes()));

    let mut body = vec![0x02, 1, 1]; // Serial number, X.509 v1.
    body.extend(FALCON_ALGORITHM);
    body.extend(NAME); // Issuer.
    body.extend(der(0x30, &validity));
    body.extend(NAME); // Subject.
    body.extend(der(0x30, &spki));
    der(0x30, &body)
}

fn certificate(body: &[u8], signature: &falcon::DetachedSignature) -> CertificateDer<'static> {
    let mut body = body.to_vec();
    body.extend(FALCON_ALGORITHM);
    body.extend(bit_string(signature.as_bytes()));
    CertificateDer::from(der(0x30, &body))
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut value = vec![0]; // Zero unused bits.
    value.extend(bytes);
    der(0x03, &value)
}

fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = u16::try_from(value.len()).expect("certificate fields fit in two length bytes");
    let mut out = vec![tag];
    match len {
        0..=127 => out.push(len as u8),
        128..=255 => out.extend([0x81, len as u8]),
        _ => {
            out.push(0x82);
            out.extend(len.to_be_bytes());
        }
    }
    out.extend(value);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handshake_rejects_a_client_offering_only_the_initial_suite() {
        let server = Identity::generate();
        let client = Identity::generate();
        let server_endpoint = quinn::Endpoint::server(
            server.server_config(PeerPin(client.public)).unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let address = server_endpoint.local_addr().unwrap();
        let server_task = tokio::spawn(crate::run_echo_server(server_endpoint.clone()));

        let mut initial_only = aws_lc_rs::default_provider();
        initial_only.kx_groups = vec![aws_lc_rs::kx_group::MLKEM768];
        initial_only.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(initial_only))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PeerPin(server.public)))
            .with_client_cert_resolver(client.credential);
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(config);

        let connecting = endpoint.connect(address, "channelauth.test").unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), connecting)
            .await
            .unwrap();
        let error = result.expect_err("the QUIC Initial cipher must never authenticate a peer");
        assert!(
            matches!(
                error,
                quinn::ConnectionError::ConnectionClosed(_)
                    | quinn::ConnectionError::TransportError(_)
            ),
            "expected the TLS handshake to close, got {error:?}",
        );
        server_endpoint.close(0u32.into(), b"test complete");
        server_task.await.unwrap();
    }
}
