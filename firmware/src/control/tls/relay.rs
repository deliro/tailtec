use p256::ecdsa::signature::Verifier;
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, ServerName,
    SignatureVerificationAlgorithm, UnixTime, alg_id,
};
use webpki::{EndEntityCert, Error, KeyUsage, anchor_from_trusted_cert};

// Self-signed ISRG Root X2 from https://letsencrypt.org/certs/isrg-root-x2.der.
// Audited SHA-256 69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470.
const ROOT: &[u8] = include_bytes!("../../isrg-root-x2.der");

pub(super) fn verify_certificate(
    cert: &EndEntityCert<'_>,
    intermediates: &[CertificateDer<'_>],
    time: UnixTime,
    name: &ServerName<'_>,
) -> Result<(), Error> {
    // The public DERP chain reaches Root X2 through ECDSA. Taking that path
    // avoids RSA's heap-allocating verification of the X1-signed cross cert.
    let root = CertificateDer::from(ROOT);
    let anchor = anchor_from_trusted_cert(&root)?;
    cert.verify_for_usage(
        &[&EcdsaAlgorithm::P256, &EcdsaAlgorithm::P384],
        &[anchor],
        intermediates,
        time,
        KeyUsage::server_auth(),
        None,
        None,
    )?;
    cert.verify_is_valid_for_subject_name(name)
}

#[derive(Debug)]
pub(super) enum EcdsaAlgorithm {
    P256,
    P384,
}

impl SignatureVerificationAlgorithm for EcdsaAlgorithm {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        match self {
            Self::P256 => {
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                    .map_err(|_| InvalidSignature)?;
                let signature =
                    p256::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
                key.verify(message, &signature)
            }
            Self::P384 => {
                let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                    .map_err(|_| InvalidSignature)?;
                let signature =
                    p384::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
                key.verify(message, &signature)
            }
        }
        .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        match self {
            Self::P256 => alg_id::ECDSA_P256,
            Self::P384 => alg_id::ECDSA_P384,
        }
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        match self {
            Self::P256 => alg_id::ECDSA_SHA256,
            Self::P384 => alg_id::ECDSA_SHA384,
        }
    }
}
