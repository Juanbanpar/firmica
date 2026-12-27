//! Public-only local files never yield a private-key session.

use crate::{
    Authentication, Availability, CertificateCandidate, Credentials, Error, IdentityReference,
    Provider, ProviderId, ProviderKey, Selection,
};
use firmica_certificates::public_file::inspect_public_certificates;
use firmica_signing::CertificateIdentity;
use sha2::{Digest, Sha256};

pub use firmica_certificates::public_file::MAX_PUBLIC_CERTIFICATE_FILE_BYTES;

/// Public certificates read from one local file.
pub struct PublicCertificateSource {
    id: ProviderId,
    certificates: Vec<CertificateCandidate>,
}

impl PublicCertificateSource {
    /// Read a DER/PEM X.509 certificate or PKCS#7 certificate collection.
    ///
    /// # Errors
    /// Rejects invalid or oversized public files.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let entries = inspect_public_certificates(bytes)?;
        let hash: String = Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let id = ProviderId::new(format!("public-file-{hash}"));
        let certificates = entries
            .into_iter()
            .enumerate()
            .map(|(index, der)| {
                CertificateCandidate::new(
                    IdentityReference::new(id.clone(), vec![index as u8]),
                    CertificateIdentity {
                        certificate_der: der,
                        additional_certificates: Vec::new(),
                    },
                    Vec::new(),
                    Authentication::None,
                    Availability::PublicOnly,
                )
            })
            .collect();
        Ok(Self { id, certificates })
    }
}

impl Provider for PublicCertificateSource {
    fn id(&self) -> &ProviderId {
        &self.id
    }

    fn is_available(&self) -> bool {
        true
    }

    fn discover(&self) -> Result<Vec<CertificateCandidate>, Error> {
        Ok(self.certificates.clone())
    }

    fn open(&mut self, _: Selection<'_>, _: Credentials) -> Result<Box<dyn ProviderKey>, Error> {
        Err(Error::NotSigningIdentity)
    }
}
