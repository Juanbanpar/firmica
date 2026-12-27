//! Direct PC/SC Spanish DNIe 3.0 / 4.0 and ISO/IEC 7816-4 PKCS#15 provider
//! (zero-OpenSC). All APDU I/O, CWA-14890 / PACE Secure Messaging, and signing
//! execute inside the resource-controlled `firmica-key-worker` process.

use super::worker::WorkerProviderKey;
use crate::{
    Authentication, Availability, CertificateCandidate, Credentials, Error, IdentityReference,
    Provider, ProviderId, ProviderKey, Selection,
};
use firmica_key_worker::{discover_pcsc_dnie, PcscDnieCredentials, WorkerError, WorkerKey};
use firmica_signing::CertificateIdentity;
use secrecy::SecretString;
use std::path::PathBuf;

pub use firmica_key_worker::{PcscCardProtocol, PcscPacePrompt};

/// Stable provider identifier for the direct PC/SC Spanish DNIe provider.
pub const PROVIDER_ID: &str = "pcsc-dnie";

/// Direct PC/SC Spanish DNIe / ISO 7816-4 smart-card provider backed by `firmica-key-worker`.
pub struct PcscDnieProvider {
    executable: PathBuf,
    id: ProviderId,
}

impl PcscDnieProvider {
    /// Construct a direct PC/SC DNIe provider backed by the isolated worker binary at `executable`.
    ///
    /// # Errors
    /// Rejects a relative worker path.
    pub fn new(executable: PathBuf) -> Result<Self, Error> {
        if !executable.is_absolute() {
            return Err(WorkerError::InvalidInput.into());
        }
        Ok(Self {
            executable,
            id: ProviderId::new(PROVIDER_ID),
        })
    }

    /// Discover certificates across PC/SC readers, optionally supplying a 6-digit CAN to
    /// establish contactless NFC PACE Secure Messaging.
    ///
    /// Never verifies a PIN. When `can` is `None`, contactless NFC DNIe cards awaiting a
    /// CAN are returned in the second element of the tuple so the UI can prompt the user.
    ///
    /// # Errors
    /// Propagates cancellation, wrong contactless CAN (`WorkerError::TokenCanIncorrect`),
    /// or worker IPC failures.
    pub fn discover_with_can(
        &self,
        can: Option<&SecretString>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(Vec<CertificateCandidate>, Vec<PcscPacePrompt>), Error> {
        let result = discover_pcsc_dnie(&self.executable, can, cancelled)?;
        let mut candidates = Vec::new();
        for card in result.cards {
            let auth = match card.protocol {
                PcscCardProtocol::DnieNfcPace => Authentication::PinAndCan,
                PcscCardProtocol::DnieCwa14890
                | PcscCardProtocol::Iso7816Pkcs15
                | PcscCardProtocol::FnmtCeres430 => Authentication::Pin,
            };
            for cert in card.certificates {
                let ref_bytes =
                    encode_reference(card.protocol, cert.key_ref, &cert.label, &card.reader_name);
                candidates.push(
                    CertificateCandidate::new(
                        IdentityReference::new(self.id.clone(), ref_bytes),
                        CertificateIdentity {
                            certificate_der: cert.der,
                            additional_certificates: Vec::new(),
                        },
                        Vec::new(),
                        auth,
                        Availability::Locked,
                    )
                    .with_pin_retries_left(card.pin_retries_left),
                );
            }
        }
        Ok((candidates, result.pace_prompts))
    }

    /// Human-readable label distinguishing a direct PC/SC certificate by card label and reader.
    pub fn selection_label(candidate: &CertificateCandidate) -> Option<String> {
        let (protocol, _key_ref, label, reader) = decode_reference(candidate.reference().key())?;
        let proto = match protocol {
            PcscCardProtocol::DnieCwa14890 => "DNIe PC/SC",
            PcscCardProtocol::DnieNfcPace => "DNIe NFC PACE",
            PcscCardProtocol::Iso7816Pkcs15 => "ISO 7816-4 PC/SC",
            PcscCardProtocol::FnmtCeres430 => "FNMT CERES 4.30+ PC/SC",
        };
        let clean_label: String = label.chars().filter(|c| !c.is_control()).collect();
        let clean_reader: String = reader.chars().filter(|c| !c.is_control()).collect();
        if clean_label.is_empty() {
            Some(format!("{clean_reader} · {proto}"))
        } else {
            Some(format!("{clean_label} · {clean_reader} · {proto}"))
        }
    }
}

impl Provider for PcscDnieProvider {
    fn id(&self) -> &ProviderId {
        &self.id
    }

    fn is_available(&self) -> bool {
        true
    }

    fn discover(&self) -> Result<Vec<CertificateCandidate>, Error> {
        self.discover_if_active(&|| false)
    }

    fn discover_if_active(
        &self,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<CertificateCandidate>, Error> {
        self.discover_with_can(None, cancelled)
            .map(|(candidates, _prompts)| candidates)
    }

    fn open(
        &mut self,
        selection: Selection<'_>,
        credentials: Credentials,
    ) -> Result<Box<dyn ProviderKey>, Error> {
        self.open_if_active(selection, credentials, &|| false)
    }

    fn open_if_active(
        &mut self,
        selection: Selection<'_>,
        credentials: Credentials,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn ProviderKey>, Error> {
        let Selection::Candidate(candidate) = selection else {
            return Err(Error::StaleIdentity);
        };
        let reference = candidate.reference();
        if reference.provider() != &self.id {
            return Err(Error::StaleIdentity);
        }
        let (_protocol, key_ref, _label, reader_name) =
            decode_reference(reference.key()).ok_or(Error::StaleIdentity)?;

        let creds = match credentials {
            Credentials::PcscDnie { pin, can } => PcscDnieCredentials { pin, can },
            Credentials::Token { user, .. } => PcscDnieCredentials {
                pin: user,
                can: None,
            },
            _ => return Err(Error::AuthenticationRequired),
        };

        let key = WorkerKey::open_pcsc_dnie(
            &self.executable,
            reader_name,
            *candidate.fingerprint(),
            key_ref,
            creds,
            cancelled,
        )
        .map_err(|error| match error {
            WorkerError::TokenIdentity => Error::StaleIdentity,
            WorkerError::TokenUnsupported => Error::NotSigningIdentity,
            _ => Error::from(error),
        })?;
        Ok(Box::new(WorkerProviderKey::new(key, reference.clone())))
    }
}

fn encode_reference(
    protocol: PcscCardProtocol,
    key_ref: u8,
    label: &str,
    reader_name: &str,
) -> Vec<u8> {
    let proto_byte = match protocol {
        PcscCardProtocol::DnieCwa14890 => 1u8,
        PcscCardProtocol::DnieNfcPace => 2u8,
        PcscCardProtocol::Iso7816Pkcs15 => 3u8,
        PcscCardProtocol::FnmtCeres430 => 4u8,
    };
    let label_bytes = label.as_bytes();
    let label_len = u16::try_from(label_bytes.len()).unwrap_or(u16::MAX);
    let label_slice = &label_bytes[..usize::from(label_len)];
    let mut out = Vec::with_capacity(4 + label_slice.len() + reader_name.len());
    out.push(proto_byte);
    out.push(key_ref);
    out.extend_from_slice(&label_len.to_be_bytes());
    out.extend_from_slice(label_slice);
    out.extend_from_slice(reader_name.as_bytes());
    out
}

fn decode_reference(bytes: &[u8]) -> Option<(PcscCardProtocol, u8, &str, &str)> {
    if bytes.len() < 5 {
        return None;
    }
    let protocol = match bytes[0] {
        1 => PcscCardProtocol::DnieCwa14890,
        2 => PcscCardProtocol::DnieNfcPace,
        3 => PcscCardProtocol::Iso7816Pkcs15,
        4 => PcscCardProtocol::FnmtCeres430,
        _ => return None,
    };
    let key_ref = bytes[1];
    let label_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    let rest = &bytes[4..];
    if rest.len() <= label_len {
        return None;
    }
    let label = std::str::from_utf8(&rest[..label_len]).ok()?;
    let reader = std::str::from_utf8(&rest[label_len..]).ok()?;
    if reader.is_empty() {
        return None;
    }
    Some((protocol, key_ref, label, reader))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_encoding_round_trips_reader_label_and_key_ref() {
        let encoded = encode_reference(
            PcscCardProtocol::DnieNfcPace,
            0x02,
            "CertFirma",
            "ACR122U PICC Interface 00 00",
        );
        let decoded = decode_reference(&encoded).unwrap();
        assert_eq!(
            decoded,
            (
                PcscCardProtocol::DnieNfcPace,
                0x02,
                "CertFirma",
                "ACR122U PICC Interface 00 00"
            )
        );
    }
}
