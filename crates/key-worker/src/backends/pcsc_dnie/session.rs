//! High-level PC/SC Spanish DNIe / ISO 7816-4 discovery and `SigningKey` session
//! orchestrating CWA-14890 (contact DNIe), BSI TR-03110 PACE (contactless NFC DNIe),
//! and standard ISO/IEC 7816-4 PKCS#15 (`IsoApplet`).

use super::{
    cwa14890::CwaSecureChannel,
    pace::{probe_card_access, PaceSecureChannel},
    pkcs15::{discover_pkcs15_certificates, ChannelOps},
    transport::{
        decode_pin_retry_sw, encode_apdu, probe_pin_retries_plain, transmit_apdu, ApduResponse,
        ApduTransport, PcscTransport,
    },
};
use crate::WorkerError;
use firmica_certificates::{ecdsa_fixed_to_der, verify_digest_signature};
use firmica_signing::{
    CertificateIdentity, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use openssl::{
    ecdsa::EcdsaSig,
    hash::{hash, MessageDigest},
    x509::X509,
};
use secrecy::{ExposeSecret, SecretString};

const ISOAPPLET_AID: &[u8] = &[
    0xF2, 0x76, 0xA2, 0x88, 0xBC, 0xFB, 0xA6, 0x9D, 0x34, 0xF3, 0x10, 0x01,
];

/// Transport/protocol family detected on a PC/SC card.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CardProtocol {
    /// Physical Spanish DNIe 2.0 / 3.0 / 4.0 contact chip (CEN CWA-14890 Secure Messaging).
    DnieCwa14890 = 1,
    /// Contactless NFC Spanish DNIe 3.0 / 4.0 (6-digit CAN + BSI TR-03110 PACE Secure Messaging).
    DnieNfcPace = 2,
    /// Standard ISO/IEC 7816-4 / PKCS#15 (`IsoApplet`) smart card without OpenSC.
    Iso7816Pkcs15 = 3,
}

/// One publicly visible certificate discovered on a PC/SC card.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DiscoveredCertificate {
    pub(crate) label: String,
    pub(crate) key_ref: u8,
    pub(crate) requires_consent: bool,
    pub(crate) der: Vec<u8>,
}

/// One PC/SC reader with an identified DNIe / ISO 7816-4 card and its readable certificates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DiscoveredCard {
    pub(crate) reader_name: String,
    pub(crate) protocol: CardProtocol,
    pub(crate) pin_retries_left: Option<u8>,
    pub(crate) certificates: Vec<DiscoveredCertificate>,
}

/// A contactless NFC DNIe reader waiting for a 6-digit CAN to establish PACE before
/// certificates can be read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PaceCardPrompt {
    pub(crate) reader_name: String,
    pub(crate) parameter_id: u8,
}

/// Complete PC/SC discovery output from one worker invocation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct DiscoveryResult {
    pub(crate) cards: Vec<DiscoveredCard>,
    pub(crate) pace_prompts: Vec<PaceCardPrompt>,
}

struct ActiveChannel<T: ApduTransport> {
    transport: T,
    mode: ChannelMode,
}

enum ChannelMode {
    Plain,
    Pace(PaceSecureChannel),
    Cwa14890(CwaSecureChannel),
}

impl<T: ApduTransport> ChannelOps for ActiveChannel<T> {
    fn apdu(
        &mut self,
        cla: u8,
        ins: u8,
        p1: u8,
        p2: u8,
        data: &[u8],
        le: Option<usize>,
    ) -> Result<ApduResponse, WorkerError> {
        match &mut self.mode {
            ChannelMode::Plain => {
                let wire = encode_apdu(cla, ins, p1, p2, data, le);
                transmit_apdu(&mut self.transport, &wire)
            }
            ChannelMode::Pace(sm) => {
                sm.transmit_sm(&mut self.transport, cla, ins, p1, p2, data, le)
            }
            ChannelMode::Cwa14890(sm) => {
                sm.transmit_sm(&mut self.transport, cla, ins, p1, p2, data, le)
            }
        }
    }
}

/// Detect whether an ATR matches the official Spanish DNIe `"jDNIe"` signature (`6A 44 4E 49 65`).
pub(crate) fn is_dnie_atr(atr: &[u8]) -> bool {
    atr.windows(5).any(|w| w == [0x6A, 0x44, 0x4E, 0x49, 0x65])
}

/// Discover all DNIe / ISO 7816-4 cards across connected PC/SC readers.
///
/// If `can` is supplied, contactless PACE cards use it to open PACE Secure Messaging and
/// enumerate certificates; otherwise contactless PACE cards are returned in `pace_prompts`.
pub(crate) fn discover(can: Option<&SecretString>) -> Result<DiscoveryResult, WorkerError> {
    let readers = PcscTransport::list_readers()?;
    let mut result = DiscoveryResult::default();
    let mut pace_can_error: Option<WorkerError> = None;

    for reader_name in readers {
        let Ok(Some(transport)) = PcscTransport::connect(&reader_name) else {
            continue;
        };
        if let Err(err) = discover_on_transport(&reader_name, transport, can, &mut result) {
            if matches!(err, WorkerError::TokenCanIncorrect) {
                pace_can_error = Some(err);
            }
        }
    }
    if result.cards.is_empty() {
        if let Some(err) = pace_can_error {
            return Err(err);
        }
    }
    Ok(result)
}

fn discover_on_transport<T: ApduTransport>(
    reader_name: &str,
    mut transport: T,
    can: Option<&SecretString>,
    result: &mut DiscoveryResult,
) -> Result<(), WorkerError> {
    // 1. Check contactless PACE first (if EF.CardAccess is present AND PKCS#15 fails pre-PACE)
    if let Some(curve) = probe_card_access(&mut transport) {
        let pre_pace_check = transmit_apdu(
            &mut transport,
            &encode_apdu(0x00, 0xA4, 0x08, 0x00, &[0x50, 0x15, 0x50, 0x31], Some(0)),
        );
        let requires_pace = pre_pace_check
            .as_ref()
            .is_ok_and(|r| r.sw1 == 0x69 && r.sw2 == 0x82);
        if requires_pace {
            let Some(can_secret) = can else {
                result.pace_prompts.push(PaceCardPrompt {
                    reader_name: reader_name.to_owned(),
                    parameter_id: curve.parameter_id(),
                });
                return Ok(());
            };
            let sm =
                PaceSecureChannel::establish(&mut transport, can_secret.expose_secret(), curve)?;
            let mut ch = ActiveChannel {
                transport,
                mode: ChannelMode::Pace(sm),
            };
            let retries = probe_pin_retries_channel(&mut ch, 0x81);
            if let Ok(entries) = discover_pkcs15_certificates(&mut ch) {
                if !entries.is_empty() {
                    result.cards.push(DiscoveredCard {
                        reader_name: reader_name.to_owned(),
                        protocol: CardProtocol::DnieNfcPace,
                        pin_retries_left: retries,
                        certificates: entries
                            .into_iter()
                            .map(|e| DiscoveredCertificate {
                                label: e.label,
                                key_ref: e.key_ref,
                                requires_consent: e.requires_consent,
                                der: e.der,
                            })
                            .collect(),
                    });
                }
            }
            return Ok(());
        }
    }

    // 2. Check physical contact Spanish DNIe (ATR contains `jDNIe` + CWA-14890 SM)
    if is_dnie_atr(transport.atr()) {
        if let Ok(sm) = CwaSecureChannel::establish(&mut transport) {
            let mut ch = ActiveChannel {
                transport,
                mode: ChannelMode::Cwa14890(sm),
            };
            let retries = probe_pin_retries_channel(&mut ch, 0x00);
            if let Ok(entries) = discover_pkcs15_certificates(&mut ch) {
                if !entries.is_empty() {
                    result.cards.push(DiscoveredCard {
                        reader_name: reader_name.to_owned(),
                        protocol: CardProtocol::DnieCwa14890,
                        pin_retries_left: retries,
                        certificates: entries
                            .into_iter()
                            .map(|e| DiscoveredCertificate {
                                label: e.label,
                                key_ref: e.key_ref,
                                requires_consent: e.requires_consent,
                                der: e.der,
                            })
                            .collect(),
                    });
                    return Ok(());
                }
            }
            return Ok(());
        }
    }

    // 3. Check standard ISO/IEC 7816-4 / PKCS#15 (`IsoApplet` AID, e.g. dnie-sim vpcd without OpenSC)
    let sel_iso = transmit_apdu(
        &mut transport,
        &encode_apdu(0x00, 0xA4, 0x04, 0x0C, ISOAPPLET_AID, None),
    );
    if sel_iso.is_ok_and(|r| r.is_ok()) {
        let retries = probe_pin_retries_plain(&mut transport, 0x81);
        let mut ch = ActiveChannel {
            transport,
            mode: ChannelMode::Plain,
        };
        if let Ok(entries) = discover_pkcs15_certificates(&mut ch) {
            if !entries.is_empty() {
                result.cards.push(DiscoveredCard {
                    reader_name: reader_name.to_owned(),
                    protocol: CardProtocol::Iso7816Pkcs15,
                    pin_retries_left: retries,
                    certificates: entries
                        .into_iter()
                        .map(|e| DiscoveredCertificate {
                            label: e.label,
                            key_ref: e.key_ref,
                            requires_consent: e.requires_consent,
                            der: e.der,
                        })
                        .collect(),
                });
            }
        }
    }
    Ok(())
}

fn probe_pin_retries_channel(ch: &mut dyn ChannelOps, pin_ref: u8) -> Option<u8> {
    let resp = ch.apdu(0x00, 0x20, 0x00, pin_ref, &[], None).ok()?;
    decode_pin_retry_sw(resp.sw1, resp.sw2)
}

/// Active PC/SC DNIe signing key held inside `firmica-key-worker`.
pub(crate) struct PcscDnieKey {
    channel: ActiveChannel<PcscTransport>,
    x509: X509,
    identity: CertificateIdentity,
    capabilities: Vec<SigningCapability>,
    key_ref: u8,
    pin_ref: u8,
    requires_consent: bool,
    pin: SecretString,
}

impl PcscDnieKey {
    fn verify_pin_now(&mut self) -> Result<(), WorkerError> {
        let pin_bytes = self.pin.expose_secret().as_bytes();
        let resp = self
            .channel
            .apdu(0x00, 0x20, 0x00, self.pin_ref, pin_bytes, None)?;
        if resp.is_ok() {
            return Ok(());
        }
        if resp.sw1 == 0x69 && resp.sw2 == 0x83 {
            return Err(WorkerError::TokenPinLocked);
        }
        if let Some(left) = decode_pin_retry_sw(resp.sw1, resp.sw2) {
            return Err(WorkerError::TokenPinIncorrect {
                retries_left: Some(left),
            });
        }
        Err(WorkerError::TokenAuthentication)
    }
}

/// Open and authenticate an explicitly selected PC/SC DNIe signing identity inside the worker.
pub(crate) fn open_signing_key(
    reader_name: &str,
    expected_cert_sha256: &[u8; 32],
    key_ref: u8,
    pin: SecretString,
    can: Option<SecretString>,
) -> Result<PcscDnieKey, WorkerError> {
    let mut transport = PcscTransport::connect(reader_name)?.ok_or(WorkerError::TokenRemoved)?;

    // Determine channel mode matching the inserted card
    let (mut channel, pin_ref) = if let Some(curve) = probe_card_access(&mut transport) {
        let pre_check = transmit_apdu(
            &mut transport,
            &encode_apdu(0x00, 0xA4, 0x08, 0x00, &[0x50, 0x15, 0x50, 0x31], Some(0)),
        )?;
        if pre_check.sw1 == 0x69 && pre_check.sw2 == 0x82 {
            let can_val = can.ok_or(WorkerError::TokenCanIncorrect)?;
            let sm = PaceSecureChannel::establish(&mut transport, can_val.expose_secret(), curve)?;
            (
                ActiveChannel {
                    transport,
                    mode: ChannelMode::Pace(sm),
                },
                0x81u8,
            )
        } else {
            open_contact_channel(transport)?
        }
    } else {
        open_contact_channel(transport)?
    };

    // Revalidate that the exact selected certificate is still on this card
    let entries = discover_pkcs15_certificates(&mut channel)?;
    let selected = entries
        .into_iter()
        .find(|e| {
            e.key_ref == key_ref
                && hash(MessageDigest::sha256(), &e.der)
                    .map(|d| d.as_ref() == expected_cert_sha256.as_slice())
                    .unwrap_or(false)
        })
        .ok_or(WorkerError::TokenIdentity)?;

    let (x509, capabilities) = capabilities_from_cert(&selected.der)?;
    if capabilities.is_empty() {
        return Err(WorkerError::TokenUnsupported);
    }

    let mut key = PcscDnieKey {
        channel,
        x509,
        identity: CertificateIdentity {
            certificate_der: selected.der,
            additional_certificates: Vec::new(),
        },
        capabilities,
        key_ref: selected.key_ref,
        pin_ref,
        requires_consent: selected.requires_consent,
        pin,
    };

    // Verify PIN immediately on open so wrong/locked PIN fails closed before review completes
    key.verify_pin_now()?;
    Ok(key)
}

fn open_contact_channel(
    mut transport: PcscTransport,
) -> Result<(ActiveChannel<PcscTransport>, u8), WorkerError> {
    if is_dnie_atr(transport.atr()) {
        if let Ok(sm) = CwaSecureChannel::establish(&mut transport) {
            return Ok((
                ActiveChannel {
                    transport,
                    mode: ChannelMode::Cwa14890(sm),
                },
                0x00,
            ));
        }
    }
    let sel = transmit_apdu(
        &mut transport,
        &encode_apdu(0x00, 0xA4, 0x04, 0x0C, ISOAPPLET_AID, None),
    )?;
    if sel.is_ok() {
        return Ok((
            ActiveChannel {
                transport,
                mode: ChannelMode::Plain,
            },
            0x81,
        ));
    }
    Err(WorkerError::TokenIdentity)
}

fn capabilities_from_cert(cert_der: &[u8]) -> Result<(X509, Vec<SigningCapability>), WorkerError> {
    let x509 = X509::from_der(cert_der).map_err(|_| WorkerError::TokenIdentity)?;
    let pk = x509.public_key().map_err(|_| WorkerError::TokenIdentity)?;
    if let Ok(rsa) = pk.rsa() {
        let bits = rsa.size() * 8;
        if !(2048..=8192).contains(&bits) {
            return Err(WorkerError::TokenUnsupported);
        }
        let algs = [
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            SignatureAlgorithm::RsaPkcs1v15Sha384,
            SignatureAlgorithm::RsaPkcs1v15Sha512,
        ];
        return Ok((x509, SigningCapability::for_key_algorithms(&algs)));
    }
    if let Ok(ec) = pk.ec_key() {
        let alg = match ec.group().curve_name() {
            Some(openssl::nid::Nid::X9_62_PRIME256V1) => SignatureAlgorithm::EcdsaP256Sha256,
            Some(openssl::nid::Nid::SECP384R1) => SignatureAlgorithm::EcdsaP384Sha384,
            _ => return Err(WorkerError::TokenUnsupported),
        };
        return Ok((x509, SigningCapability::for_key_algorithms(&[alg])));
    }
    Ok((x509, Vec::new()))
}

impl SigningKey for PcscDnieKey {
    fn identity(&self) -> &CertificateIdentity {
        &self.identity
    }

    fn capabilities(&self) -> &[SigningCapability] {
        &self.capabilities
    }

    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        if !self.capabilities.contains(&SigningCapability {
            algorithm,
            input: input.kind(),
        }) {
            return Err(SigningError::UnsupportedOperation);
        }
        // Re-verify PIN for per-signature consent (`userConsent = 1` on DNIe `CertFirma`)
        if self.requires_consent {
            self.verify_pin_now()
                .map_err(|_| SigningError::BackendFailure)?;
        }

        let digest = input.digest_for(algorithm)?;
        let (alg_ref, payload) = match algorithm {
            SignatureAlgorithm::RsaPkcs1v15Sha256 => (0x11u8, wrap_digest_info_sha256(&digest)),
            SignatureAlgorithm::RsaPkcs1v15Sha384 => (0x11u8, wrap_digest_info_sha384(&digest)),
            SignatureAlgorithm::RsaPkcs1v15Sha512 => (0x11u8, wrap_digest_info_sha512(&digest)),
            SignatureAlgorithm::EcdsaP256Sha256 | SignatureAlgorithm::EcdsaP384Sha384 => {
                (0x21u8, digest.clone())
            }
            _ => return Err(SigningError::UnsupportedOperation),
        };

        // MSE:SET DST (00 22 41 B6) with alg ref (0x80) and key ref (0x84)
        let mse_data = [0x80, 0x01, alg_ref, 0x84, 0x01, self.key_ref];
        let mse_resp = self
            .channel
            .apdu(0x00, 0x22, 0x41, 0xB6, &mse_data, None)
            .map_err(|_| SigningError::BackendFailure)?;
        if !mse_resp.is_ok() {
            return Err(SigningError::BackendFailure);
        }

        // PSO:COMPUTE DIGITAL SIGNATURE (00 2A 9E 9A)
        let pso_resp = self
            .channel
            .apdu(0x00, 0x2A, 0x9E, 0x9A, &payload, Some(256))
            .map_err(|_| SigningError::BackendFailure)?;
        if !pso_resp.is_ok() {
            return Err(SigningError::BackendFailure);
        }

        let value = if let Some(coord_len) = algorithm.ecdsa_coord_len() {
            if EcdsaSig::from_der(&pso_resp.data).is_ok() {
                pso_resp.data
            } else {
                ecdsa_fixed_to_der(&pso_resp.data, coord_len)?
            }
        } else {
            pso_resp.data
        };

        verify_digest_signature(&self.x509, algorithm, &digest, &value)?;
        Ok(Signature { algorithm, value })
    }
}

fn wrap_digest_info_sha256(digest: &[u8]) -> Vec<u8> {
    let mut out = vec![
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    out.extend_from_slice(digest);
    out
}

fn wrap_digest_info_sha384(digest: &[u8]) -> Vec<u8> {
    let mut out = vec![
        0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
        0x05, 0x00, 0x04, 0x30,
    ];
    out.extend_from_slice(digest);
    out
}

fn wrap_digest_info_sha512(digest: &[u8]) -> Vec<u8> {
    let mut out = vec![
        0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
        0x05, 0x00, 0x04, 0x40,
    ];
    out.extend_from_slice(digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_dnie_atr_signature() {
        let dnie3 = [
            0x3B, 0x7F, 0x96, 0x00, 0x00, 0x00, 0x6A, 0x44, 0x4E, 0x49, 0x65, 0x10, 0x02, 0x4C,
            0x34, 0x01, 0x13, 0x03, 0x90, 0x00,
        ];
        assert!(is_dnie_atr(&dnie3));
        assert!(!is_dnie_atr(&[0x3B, 0x80, 0x80, 0x01, 0x01]));
    }
}
