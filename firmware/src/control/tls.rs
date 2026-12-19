mod relay;

use alloc::vec::Vec as AllocVec;
use core::time::Duration;

use embedded_tls::{
    Aes128GcmSha256, CertificateEntryRef, CertificateRef, CertificateVerifyRef, CryptoProvider,
    CryptoRngCore, Sha256, SignatureScheme, TlsError, TlsVerifier,
};
use esp_hal::rng::Trng;
use esp_radio::wifi::{StationRxQueueLimit, try_limit_station_rx_queue};
use heapless::Vec;
use rsa::{
    RsaPublicKey,
    pkcs1::DecodeRsaPublicKey,
    pkcs1v15, pss,
    sha2::{Digest, Sha384, Sha512},
    signature::Verifier,
};
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, ServerName,
    SignatureVerificationAlgorithm, UnixTime, alg_id,
};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use self::relay::EcdsaAlgorithm;
use super::HOST;

// ISRG Root X1 from https://letsencrypt.org/certificates/.
const ROOT: &[u8] = include_bytes!("../isrg-root-x1.der");
const MAX_LEAF_BYTES: usize = 2048;
const STATION_RX_DURING_RSA: usize = 3;

pub struct Provider<'name> {
    rng: Trng,
    pub verifier: ServerVerifier<'name>,
}

impl Provider<'static> {
    pub fn new(unix_seconds: u64) -> Result<Self, &'static str> {
        Self::with_profile(unix_seconds, HOST, HOST, Profile::Control)
    }
}

impl<'name> Provider<'name> {
    pub fn for_relay(
        unix_seconds: u64,
        sni: &'name str,
        certificate_name: &'name str,
    ) -> Result<Self, &'static str> {
        Self::with_profile(unix_seconds, sni, certificate_name, Profile::Relay)
    }

    fn with_profile(
        unix_seconds: u64,
        sni: &'name str,
        certificate_name: &'name str,
        profile: Profile,
    ) -> Result<Self, &'static str> {
        let _ = ServerName::try_from(certificate_name).map_err(|_| "TLS name")?;
        Ok(Self {
            rng: Trng::try_new().map_err(|_| "entropy")?,
            verifier: ServerVerifier {
                time: UnixTime::since_unix_epoch(Duration::from_secs(unix_seconds)),
                sni,
                certificate_name,
                profile,
                sni_checked: false,
                leaf: AllocVec::new(),
                transcript: None,
                authenticated: false,
                rsa_memory_rejected: false,
            },
        })
    }
}

impl CryptoProvider for Provider<'_> {
    type CipherSuite = Aes128GcmSha256;
    type Signature = [u8; 0];

    fn rng(&mut self) -> impl CryptoRngCore {
        &mut self.rng
    }

    fn verifier(&mut self) -> Result<&mut impl TlsVerifier<Self::CipherSuite>, TlsError> {
        Ok(&mut self.verifier)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Control,
    Relay,
}

pub struct ServerVerifier<'name> {
    profile: Profile,
    time: UnixTime,
    sni: &'name str,
    certificate_name: &'name str,
    sni_checked: bool,
    leaf: AllocVec<u8>,
    transcript: Option<Sha256>,
    pub authenticated: bool,
    rsa_memory_rejected: bool,
}

impl ServerVerifier<'_> {
    pub const fn rsa_memory_rejected(&self) -> bool {
        self.rsa_memory_rejected
    }

    fn require_rsa_memory(&mut self, phase: &str) -> Result<Option<StationRxQueueLimit>, TlsError> {
        let rx_limit = if crate::network_status::socks_active() == 0 {
            None
        } else {
            Some(try_limit_station_rx_queue(STATION_RX_DURING_RSA).ok_or(TlsError::InternalError)?)
        };
        require_rsa_memory(phase).inspect_err(|_| self.rsa_memory_rejected = true)?;
        Ok(rx_limit)
    }
}

impl TlsVerifier<Aes128GcmSha256> for ServerVerifier<'_> {
    fn set_hostname_verification(&mut self, hostname: &str) -> Result<(), TlsError> {
        if hostname != self.sni {
            return Err(TlsError::InvalidCertificate);
        }
        self.sni_checked = true;
        Ok(())
    }

    fn verify_certificate(
        &mut self,
        transcript: &Sha256,
        cert: CertificateRef<'_>,
    ) -> Result<(), TlsError> {
        if self.transcript.is_some() || self.authenticated || !self.sni_checked {
            return Err(TlsError::InvalidHandshake);
        }
        let Some((CertificateEntryRef::X509(leaf), chain)) = cert.entries.split_first() else {
            return Err(TlsError::InvalidCertificate);
        };
        let mut intermediates = Vec::<_, 15>::new();
        for entry in chain {
            let CertificateEntryRef::X509(der) = entry else {
                return Err(TlsError::InvalidCertificate);
            };
            intermediates
                .push(CertificateDer::from(*der))
                .map_err(|_| TlsError::InvalidCertificate)?;
        }
        let leaf_der = CertificateDer::from(*leaf);
        let cert = EndEntityCert::try_from(&leaf_der).map_err(|_| TlsError::InvalidCertificate)?;
        let certificate_name = ServerName::try_from(self.certificate_name)
            .map_err(|_| TlsError::InvalidCertificate)?;
        if self.profile == Profile::Relay {
            esp_println::println!("TAILTEC DERP TLS CERTIFICATE");
            if relay::verify_certificate(&cert, &intermediates, self.time, &certificate_name)
                .is_err()
            {
                let _rx_limit = self.require_rsa_memory("derp-rsa")?;
                verify_rsa_certificate(&cert, &intermediates, self.time, &certificate_name)?;
            }
        } else {
            let _rx_limit = self.require_rsa_memory("control-rsa")?;
            verify_rsa_certificate(&cert, &intermediates, self.time, &certificate_name)?;
        }
        if leaf.len() > MAX_LEAF_BYTES {
            return Err(TlsError::InsufficientSpace);
        }
        self.leaf
            .try_reserve_exact(leaf.len())
            .map_err(|_| TlsError::InsufficientSpace)?;
        self.leaf.extend_from_slice(leaf);
        self.transcript = Some(transcript.clone());
        if self.profile == Profile::Relay {
            esp_println::println!("TAILTEC DERP TLS CERTIFICATE VERIFIED");
        }
        Ok(())
    }

    fn verify_signature(&mut self, verify: CertificateVerifyRef<'_>) -> Result<(), TlsError> {
        let transcript = self.transcript.take().ok_or(TlsError::InvalidHandshake)?;
        let scheme = verify.signature_scheme;
        let _rx_limit = if matches!(
            scheme,
            SignatureScheme::RsaPssRsaeSha256
                | SignatureScheme::RsaPssRsaeSha384
                | SignatureScheme::RsaPssRsaeSha512
        ) {
            self.require_rsa_memory(match self.profile {
                Profile::Control => "control-rsa",
                Profile::Relay => "derp-rsa",
            })?
        } else {
            None
        };
        let algorithm: &dyn SignatureVerificationAlgorithm = match (self.profile, scheme) {
            (_, SignatureScheme::RsaPssRsaeSha256) => &RsaAlgorithm::PssSha256,
            (_, SignatureScheme::RsaPssRsaeSha384) => &RsaAlgorithm::PssSha384,
            (_, SignatureScheme::RsaPssRsaeSha512) => &RsaAlgorithm::PssSha512,
            (Profile::Relay, SignatureScheme::EcdsaSecp256r1Sha256) => &EcdsaAlgorithm::P256,
            (Profile::Relay, SignatureScheme::EcdsaSecp384r1Sha384) => &EcdsaAlgorithm::P384,
            _ => return Err(TlsError::InvalidSignatureScheme),
        };
        // RFC 8446 section 4.4.3 signs the handshake transcript with a server-specific context.
        let mut message = Vec::<u8, 130>::new();
        message
            .resize(64, b' ')
            .map_err(|_| TlsError::EncodeError)?;
        message
            .extend_from_slice(b"TLS 1.3, server CertificateVerify\0")
            .map_err(|_| TlsError::EncodeError)?;
        message
            .extend_from_slice(&transcript.finalize())
            .map_err(|_| TlsError::EncodeError)?;
        let leaf = CertificateDer::from(self.leaf.as_slice());
        EndEntityCert::try_from(&leaf)
            .map_err(|_| TlsError::InvalidCertificate)?
            .verify_signature(algorithm, &message, verify.signature)
            .map_err(|_| TlsError::InvalidSignature)?;
        self.authenticated = true;
        Ok(())
    }
}

// num-bigint-dig RSA verification precomputes 16 Montgomery values, each
// reserving twice the modulus size. A 4096-bit key alone needs 16 KiB
// for the table, plus space for operands, conversions and scratch.
const RSA_HEADROOM: usize = 24 * 1024;

fn largest_region_free() -> usize {
    esp_alloc::HEAP
        .stats()
        .region_stats
        .iter()
        .flatten()
        .map(|region| region.free)
        .max()
        .unwrap_or_default()
}

pub fn has_rsa_headroom_for(bytes: usize) -> bool {
    largest_region_free() >= RSA_HEADROOM.saturating_add(bytes)
}

fn require_rsa_memory(phase: &str) -> Result<(), TlsError> {
    crate::memory::report(phase);
    let most_free_in_one_region = largest_region_free();
    if most_free_in_one_region < RSA_HEADROOM {
        esp_println::println!(
            "TAILTEC TLS RSA MEMORY phase={} largest_region_free={}",
            phase,
            most_free_in_one_region
        );
        return Err(TlsError::OutOfMemory);
    }
    Ok(())
}

fn verify_rsa_certificate(
    cert: &EndEntityCert<'_>,
    intermediates: &[CertificateDer<'_>],
    time: UnixTime,
    name: &ServerName<'_>,
) -> Result<(), TlsError> {
    let root = CertificateDer::from(ROOT);
    let anchor = anchor_from_trusted_cert(&root).map_err(|_| TlsError::InvalidCertificate)?;
    cert.verify_for_usage(
        &[&RsaAlgorithm::Pkcs1Sha256],
        &[anchor],
        intermediates,
        time,
        KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|_| TlsError::InvalidCertificate)?;
    cert.verify_is_valid_for_subject_name(name)
        .map_err(|_| TlsError::InvalidCertificate)
}

#[derive(Debug)]
enum RsaAlgorithm {
    Pkcs1Sha256,
    PssSha256,
    PssSha384,
    PssSha512,
}

impl SignatureVerificationAlgorithm for RsaAlgorithm {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        // Bound the DER before the big integers are allocated (a 4096-bit
        // modulus is at most 513 DER INTEGER bytes, including the sign byte).
        if public_key.len() > 544 || signature.len() > 512 {
            return Err(InvalidSignature);
        }
        let key = RsaPublicKey::from_pkcs1_der(public_key).map_err(|_| InvalidSignature)?;
        if !(2048..=4096).contains(&rsa::traits::PublicKeyParts::n(&key).bits()) {
            return Err(InvalidSignature);
        }
        if matches!(self, Self::Pkcs1Sha256) {
            let signature =
                pkcs1v15::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
            return pkcs1v15::VerifyingKey::<Sha256>::new(key)
                .verify(message, &signature)
                .map_err(|_| InvalidSignature);
        }
        let signature = pss::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
        match self {
            Self::PssSha256 => pss::VerifyingKey::<Sha256>::new(key).verify(message, &signature),
            Self::PssSha384 => pss::VerifyingKey::<Sha384>::new(key).verify(message, &signature),
            Self::PssSha512 => pss::VerifyingKey::<Sha512>::new(key).verify(message, &signature),
            Self::Pkcs1Sha256 => return Err(InvalidSignature),
        }
        .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        match self {
            Self::Pkcs1Sha256 => alg_id::RSA_PKCS1_SHA256,
            Self::PssSha256 => alg_id::RSA_PSS_SHA256,
            Self::PssSha384 => alg_id::RSA_PSS_SHA384,
            Self::PssSha512 => alg_id::RSA_PSS_SHA512,
        }
    }
}
