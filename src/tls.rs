//! TLS/QUIC configuration.
//!
//! The server makes a fresh self-signed certificate per session. Its SHA-256
//! fingerprint reaches the client over the already-authenticated SSH channel,
//! and the client accepts exactly that certificate (and checks the handshake
//! signature against it). The session token, sent inside the encrypted
//! connection, then authenticates the client to the server.

use anyhow::Result;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::x509::{X509NameBuilder, X509};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;

use crate::proto::ALPN;

/// Mosh-style liveness: probe often, and give up on a silent path quickly.
/// A dead connection is cheap to replace because the session outlives it.
pub const KEEP_ALIVE: Duration = Duration::from_secs(5);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(20);

/// Socket buffer size asked for. A burst of packets larger than the
/// receive buffer is dropped, and QUIC takes any loss as congestion and
/// slows down; Linux's default (208 KiB, about 90 packets) costs a
/// noticeable part of a fast link.
const SOCKET_BUFFER: usize = 8 << 20;
/// Below this, suggest raising the system's limit.
const SOCKET_BUFFER_ENOUGH: usize = 2 << 20;

/// Give a UDP socket large send and receive buffers: beyond the system's
/// limit if we may (CAP_NET_ADMIN), else up to it. Returns a hint to show
/// when the receive buffer stayed small.
pub fn size_socket_buffers(socket: &std::net::UdpSocket) -> Option<String> {
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    let set = |option: libc::c_int, bytes: usize| {
        let value = libc::c_int::try_from(bytes).unwrap_or(libc::c_int::MAX);
        // SAFETY: setsockopt on a descriptor we own, with an int option.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                std::ptr::from_ref(&value).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0
        }
    };
    let get = |option: libc::c_int| {
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: getsockopt on a descriptor we own, into an int.
        let ok = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, option, std::ptr::from_mut(&mut value).cast(), &mut len) == 0 };
        if ok { usize::try_from(value).unwrap_or(0) } else { 0 }
    };
    for (force, plain) in [(libc::SO_RCVBUFFORCE, libc::SO_RCVBUF), (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF)] {
        if !set(force, SOCKET_BUFFER) {
            set(plain, SOCKET_BUFFER);
        }
    }
    // The kernel reports twice the size asked for (it counts its overhead).
    let granted = get(libc::SO_RCVBUF) / 2;
    (granted < SOCKET_BUFFER_ENOUGH).then(|| {
        format!(
            "the UDP receive buffer is limited to {} KiB, which can drop packets and slow large transfers; \
             raise the limit with: sudo sysctl -w net.core.rmem_max={SOCKET_BUFFER} net.core.wmem_max={SOCKET_BUFFER}",
            granted >> 10
        )
    })
}

/// OpenSSL for the handshake (X25519MLKEM768 key exchange, signatures,
/// randomness), ring for the cipher suites: these encrypt every packet, and
/// ring's are 3-4x faster per packet (it sets up its keys once, where the
/// OpenSSL provider builds a cipher context for each packet).
fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
            rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        ..rustls_openssl::default_provider()
    })
}

fn transport() -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(KEEP_ALIVE));
    t.max_idle_timeout(Some(IDLE_TIMEOUT.try_into().expect("valid idle timeout")));
    // quinn's defaults (1.25 MB per stream, 10 MB in flight, 100 streams)
    // cap a 4 MiB upload piece at several round trips, and would let 64
    // uploads plus 16 fetches crowd out interactive requests.
    t.stream_receive_window(quinn::VarInt::from_u32(16 << 20));
    t.receive_window(quinn::VarInt::from_u32(64 << 20));
    t.send_window(64 << 20);
    t.max_concurrent_bidi_streams(quinn::VarInt::from_u32(256));
    t
}

/// Returns the server config and the hex SHA-256 fingerprint of its certificate.
pub fn server_config() -> Result<(quinn::ServerConfig, String)> {
    let (tls, fingerprint) = server_tls()?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::new(transport()));
    // Accept a client whose address changes mid-connection (roaming).
    config.migration(true);
    Ok((config, fingerprint))
}

fn server_tls() -> Result<(rustls::ServerConfig, String)> {
    let (cert, key) = self_signed_cert()?;
    let fingerprint = hex::encode(Sha256::digest(cert.as_ref()));
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    Ok((tls, fingerprint))
}

/// A fresh Ed25519 certificate for this session. Its validity dates don't
/// matter: the client pins the exact certificate instead of checking them.
fn self_signed_cert() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let key = PKey::generate_ed25519()?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "moshfs")?;
    let name = name.build();
    let mut serial = BigNum::new()?;
    serial.rand(127, MsbOption::MAYBE_ZERO, false)?;

    let serial = serial.to_asn1_integer()?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(3650)?;

    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(&key)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;
    builder.sign(&key, MessageDigest::null())?; // Ed25519 hashes internally
    let cert = builder.build();

    Ok((
        CertificateDer::from(cert.to_der()?),
        PrivatePkcs8KeyDer::from(key.private_key_to_pkcs8()?).into(),
    ))
}

pub fn client_config(fingerprint: [u8; 32]) -> Result<quinn::ClientConfig> {
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls(fingerprint)?)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport()));
    Ok(config)
}

fn client_tls(fingerprint: [u8; 32]) -> Result<rustls::ClientConfig> {
    let provider = provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCert { fingerprint, provider }))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    Ok(tls)
}

/// The verifier's error when the server's certificate isn't the pinned one:
/// whatever answers on that address now is not our server.
pub const FINGERPRINT_MISMATCH: &str = "server certificate does not match the fingerprint received over SSH";

/// Accepts only the certificate whose fingerprint came over SSH.
#[derive(Debug)]
struct PinnedCert {
    fingerprint: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if got == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(FINGERPRINT_MISMATCH.into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConnection, NamedGroup, ServerConnection};

    /// Run a TLS handshake between our client and server configs in memory.
    fn handshake(
        client: rustls::ClientConfig,
        server: rustls::ServerConfig,
    ) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
        let mut c = ClientConnection::new(Arc::new(client), "moshfs".try_into().unwrap())?;
        let mut s = ServerConnection::new(Arc::new(server))?;
        for _ in 0..20 {
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok((c, s));
            }
            let mut buf = Vec::new();
            c.write_tls(&mut buf).unwrap();
            let mut rd = &buf[..];
            while !rd.is_empty() {
                s.read_tls(&mut rd).unwrap();
                s.process_new_packets()?;
            }
            let mut buf = Vec::new();
            s.write_tls(&mut buf).unwrap();
            let mut rd = &buf[..];
            while !rd.is_empty() {
                c.read_tls(&mut rd).unwrap();
                c.process_new_packets()?;
            }
        }
        panic!("handshake did not finish");
    }

    fn fingerprint_bytes(hex_fp: &str) -> [u8; 32] {
        hex::decode(hex_fp).unwrap().try_into().unwrap()
    }

    #[test]
    fn negotiates_post_quantum_tls13_with_pinned_cert() {
        let (server, fp) = server_tls().unwrap();
        let client = client_tls(fingerprint_bytes(&fp)).unwrap();
        let (c, s) = handshake(client, server).expect("handshake with the pinned certificate");

        assert_eq!(c.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(c.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519MLKEM768);
        assert_eq!(s.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519MLKEM768);
        assert_eq!(c.alpn_protocol(), Some(ALPN));
        assert_eq!(c.negotiated_cipher_suite().unwrap().suite(), rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
        // Packets are encrypted by ring's implementation of it.
        let ring_suite = rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384;
        let (rustls::SupportedCipherSuite::Tls13(used), rustls::SupportedCipherSuite::Tls13(ring)) =
            (c.negotiated_cipher_suite().unwrap(), ring_suite)
        else {
            panic!("TLS 1.3 suites")
        };
        assert!(std::ptr::eq(used, ring), "the negotiated suite should be ring's");
        assert!(used.quic.is_some(), "and usable for QUIC");
        println!(
            "key exchange: {:?}, cipher suite: {:?}",
            c.negotiated_key_exchange_group().unwrap().name(),
            c.negotiated_cipher_suite().unwrap().suite()
        );
    }

    #[test]
    fn rejects_a_different_certificate() {
        let (server, _) = server_tls().unwrap();
        let (_, other_fp) = server_tls().unwrap();
        let client = client_tls(fingerprint_bytes(&other_fp)).unwrap();
        assert!(handshake(client, server).is_err());
    }

    #[test]
    fn each_session_gets_a_fresh_certificate() {
        let (_, a) = server_tls().unwrap();
        let (_, b) = server_tls().unwrap();
        assert_ne!(a, b);
    }
}
