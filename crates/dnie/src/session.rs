//! High-level Spanish DNIe / ISO 7816-4 discovery and `SigningKey` session
//! orchestrating BSI TR-03110 PACE (contactless NFC DNIe), optional CEN CWA-14890
//! (contact DNIe), and standard ISO/IEC 7816-4 PKCS#15 (`IsoApplet`).

#[cfg(feature = "cwa14890")]
use crate::cwa14890::CwaSecureChannel;
use crate::{
    pace::{probe_card_access_info, PacePassword, PaceSecureChannel},
    pkcs15::{discover_pkcs15_certificates, ChannelOps},
    transport::{
        decode_pin_retry_sw, encode_apdu, probe_pin_retries_plain, transmit_apdu, ApduResponse,
        ApduTransport,
    },
    DnieError,
};
use der::{asn1::ObjectIdentifier, Decode};
use firmica_signing::{
    CertificateIdentity, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use rsa::{pkcs1::DecodeRsaPublicKey, pkcs1v15, traits::PublicKeyParts, PublicKey as RsaPublicKey};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256, Sha384, Sha512};
use signature::hazmat::PrehashVerifier;
use x509_cert::Certificate;

const ISOAPPLET_AID: &[u8] = &[
    0xF2, 0x76, 0xA2, 0x88, 0xBC, 0xFB, 0xA6, 0x9D, 0x34, 0xF3, 0x10, 0x01,
];

const RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const EC_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");

/// Transport/protocol family detected on a smart card.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CardProtocol {
    /// Physical Spanish DNIe 2.0 / 3.0 / 4.0 contact chip (CEN CWA-14890 Secure Messaging).
    DnieCwa14890 = 1,
    /// Contactless NFC Spanish DNIe 3.0 / 4.0 (6-digit CAN + BSI TR-03110 PACE Secure Messaging).
    DnieNfcPace = 2,
    /// Standard ISO/IEC 7816-4 / PKCS#15 (`IsoApplet`) smart card without OpenSC.
    Iso7816Pkcs15 = 3,
    /// Physical FNMT-RCM CERES 4.30+ (`CeresSc`) contact chip (CEN CWA-14890 Secure Messaging).
    FnmtCeres430 = 4,
}

/// One publicly visible certificate discovered on a card.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveredCertificate {
    /// PKCS#15 certificate label (`CertAutenticacion`, `CertFirma`, etc.).
    pub label: String,
    /// Card private-key reference (`PrKDF.keyReference`).
    pub key_ref: u8,
    /// Whether the card requires per-signature PIN verification (`userConsent > 0`).
    pub requires_consent: bool,
    /// Uncompressed X.509 DER certificate bytes.
    pub der: Vec<u8>,
    /// Precomputed SHA-256 fingerprint of [`Self::der`], directly passable to
    /// [`open_signing_key_on_transport`].
    pub cert_sha256: [u8; 32],
}

/// One reader/session with an identified DNIe / ISO 7816-4 card and its readable certificates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveredCard {
    /// Reader or transport display name.
    pub reader_name: String,
    /// Detected card protocol family.
    pub protocol: CardProtocol,
    /// Remaining PIN retries reported non-destructively by the card, when known.
    pub pin_retries_left: Option<u8>,
    /// Publicly discovered certificate slots bound to private keys.
    pub certificates: Vec<DiscoveredCertificate>,
}

/// A contactless NFC DNIe waiting for a 6-digit CAN to establish PACE before certificates can be read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaceCardPrompt {
    /// Reader or transport display name.
    pub reader_name: String,
    /// BSI TR-03110 PACE domain parameter ID (`13` = `brainpoolP256r1`, `12` = `secp256r1`).
    pub parameter_id: u8,
}

/// Complete discovery output across one or more transports.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DiscoveryResult {
    /// Discovered cards with readable certificate lists.
    pub cards: Vec<DiscoveredCard>,
    /// Contactless PACE cards requiring a 6-digit CAN before certificate discovery.
    pub pace_prompts: Vec<PaceCardPrompt>,
}

struct ActiveChannel<T: ApduTransport> {
    transport: T,
    mode: ChannelMode,
}

enum ChannelMode {
    Plain,
    Pace(PaceSecureChannel),
    #[cfg(feature = "cwa14890")]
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
    ) -> Result<ApduResponse, DnieError> {
        match &mut self.mode {
            ChannelMode::Plain => {
                let wire = encode_apdu(cla, ins, p1, p2, data, le);
                transmit_apdu(&mut self.transport, &wire)
            }
            ChannelMode::Pace(sm) => {
                sm.transmit_sm(&mut self.transport, cla, ins, p1, p2, data, le)
            }
            #[cfg(feature = "cwa14890")]
            ChannelMode::Cwa14890(sm) => {
                sm.transmit_sm(&mut self.transport, cla, ins, p1, p2, data, le)
            }
        }
    }
}

/// Detect whether an ATR matches the official Spanish DNIe `"jDNIe"` signature (`6A 44 4E 49 65`).
pub fn is_dnie_atr(atr: &[u8]) -> bool {
    atr.windows(5).any(|w| w == [0x6A, 0x44, 0x4E, 0x49, 0x65])
}

/// Extract the `(major, minor_bcd)` version bytes (`atr[15]`, `atr[16]`) if `atr` matches the
/// FNMT-RCM CERES `CeresSc.ATR_TC` template (`3B 7F ?? 00 00 00 6A 46 4E 4D 54 ... 03 90 00`).
pub fn ceres_version(atr: &[u8]) -> Option<(u8, u8)> {
    // Matches `ctt-gob-es/jmulticard` `CeresSc.ATR_TC` / `ATR_MASK_TC`:
    //   0..2  : 3B 7F
    //   2     : masked (0x00)
    //   3..11 : 00 00 00 6A 46 4E 4D 54 ("\0\0\0jFNMT")
    //   11..17: masked (bytes 15..=16 hold major / minor BCD version, e.g. 0x04, 0x30 for 4.30)
    //   17..20: 03 90 00
    if atr.len() != 20 {
        return None;
    }
    if atr[0] == 0x3B
        && atr[1] == 0x7F
        && atr[3..11] == [0x00, 0x00, 0x00, 0x6A, 0x46, 0x4E, 0x4D, 0x54]
        && atr[17..20] == [0x03, 0x90, 0x00]
    {
        Some((atr[15], atr[16]))
    } else {
        None
    }
}

/// Detect whether an ATR matches an **FNMT-RCM CERES 4.30+** (`CeresSc`) card with CWA-14890
/// Secure Messaging. Legacy CERES `< 4.30` cards return `false` (fail-closed).
pub fn is_ceres_430_atr(atr: &[u8]) -> bool {
    ceres_version(atr)
        .is_some_and(|(major, minor)| major > 0x04 || (major == 0x04 && minor >= 0x30))
}

/// Discover DNIe / ISO 7816-4 certificates (or PACE CAN prompt) over any [`ApduTransport`].
pub fn discover_on_transport<T: ApduTransport>(
    reader_name: &str,
    mut transport: T,
    can: Option<&SecretString>,
    result: &mut DiscoveryResult,
) -> Result<(), DnieError> {
    // 1. Check contactless PACE first (if EF.CardAccess is present AND PKCS#15 fails pre-PACE)
    if let Some(pace_info) = probe_card_access_info(&mut transport) {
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
                    parameter_id: pace_info.curve.parameter_id(),
                });
                return Ok(());
            };
            let password = PacePassword::can(can_secret.clone());
            let sm =
                PaceSecureChannel::establish_with_password(&mut transport, &password, pace_info)?;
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
                            .map(|e| {
                                let cert_sha256: [u8; 32] = Sha256::digest(&e.der).into();
                                DiscoveredCertificate {
                                    label: e.label,
                                    key_ref: e.key_ref,
                                    requires_consent: e.requires_consent,
                                    der: e.der,
                                    cert_sha256,
                                }
                            })
                            .collect(),
                    });
                }
            }
            return Ok(());
        }
    }

    // 2. Check physical contact Spanish DNIe (`jDNIe`) or FNMT CERES 4.30+ (`jFNMT` >= 4.30)
    #[cfg(feature = "cwa14890")]
    if let Some(protocol) = if is_dnie_atr(transport.atr()) {
        Some(CardProtocol::DnieCwa14890)
    } else if is_ceres_430_atr(transport.atr()) {
        Some(CardProtocol::FnmtCeres430)
    } else {
        None
    } {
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
                        protocol,
                        pin_retries_left: retries,
                        certificates: entries
                            .into_iter()
                            .map(|e| {
                                let cert_sha256: [u8; 32] = Sha256::digest(&e.der).into();
                                DiscoveredCertificate {
                                    label: e.label,
                                    key_ref: e.key_ref,
                                    requires_consent: e.requires_consent,
                                    der: e.der,
                                    cert_sha256,
                                }
                            })
                            .collect(),
                    });
                    return Ok(());
                }
            }
            return Ok(());
        }
    }

    // 3. Check standard ISO/IEC 7816-4 / PKCS#15 (`IsoApplet` AID)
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
                        .map(|e| {
                            let cert_sha256: [u8; 32] = Sha256::digest(&e.der).into();
                            DiscoveredCertificate {
                                label: e.label,
                                key_ref: e.key_ref,
                                requires_consent: e.requires_consent,
                                der: e.der,
                                cert_sha256,
                            }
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

/// Active DNIe / ISO 7816-4 signing key generic over any [`ApduTransport`].
pub struct DnieSigningKey<T: ApduTransport> {
    channel: ActiveChannel<T>,
    cert: Certificate,
    identity: CertificateIdentity,
    capabilities: Vec<SigningCapability>,
    key_ref: u8,
    pin_ref: u8,
    requires_consent: bool,
    pin: SecretString,
}

impl<T: ApduTransport> DnieSigningKey<T> {
    /// Attach additional intermediate CA certificates (for example `AC DNIE 004/005/006`)
    /// so CAdES/PAdES/XAdES/JAdES/CB-AdES encoders embed the complete signing chain.
    pub fn with_additional_certificates(mut self, certs: Vec<Vec<u8>>) -> Self {
        self.identity.additional_certificates = certs;
        self
    }

    /// Consume this signing key and return its underlying [`ApduTransport`] (for example
    /// to call `CcidApduTransport::power_off` or reuse a session without reconnecting).
    pub fn into_transport(self) -> T {
        self.channel.transport
    }

    fn verify_pin_now(&mut self) -> Result<(), DnieError> {
        let pin_bytes = self.pin.expose_secret().as_bytes();
        let resp = self
            .channel
            .apdu(0x00, 0x20, 0x00, self.pin_ref, pin_bytes, None)?;
        if resp.is_ok() {
            return Ok(());
        }
        if resp.sw1 == 0x69 && resp.sw2 == 0x83 {
            return Err(DnieError::TokenPinLocked);
        }
        if let Some(left) = decode_pin_retry_sw(resp.sw1, resp.sw2) {
            return Err(DnieError::TokenPinIncorrect {
                retries_left: Some(left),
            });
        }
        Err(DnieError::TokenAuthentication)
    }
}

/// Open and authenticate an explicitly selected DNIe signing identity over any [`ApduTransport`].
pub fn open_signing_key_on_transport<T: ApduTransport>(
    mut transport: T,
    expected_cert_sha256: &[u8; 32],
    key_ref: u8,
    pin: SecretString,
    can: Option<SecretString>,
) -> Result<DnieSigningKey<T>, DnieError> {
    let (mut channel, pin_ref) = if let Some(pace_info) = probe_card_access_info(&mut transport) {
        let pre_check = transmit_apdu(
            &mut transport,
            &encode_apdu(0x00, 0xA4, 0x08, 0x00, &[0x50, 0x15, 0x50, 0x31], Some(0)),
        )?;
        if pre_check.sw1 == 0x69 && pre_check.sw2 == 0x82 {
            let can_val = can.ok_or(DnieError::TokenCanIncorrect)?;
            let password = PacePassword::can(can_val);
            let sm =
                PaceSecureChannel::establish_with_password(&mut transport, &password, pace_info)?;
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
        .find(|e| e.key_ref == key_ref && Sha256::digest(&e.der).as_slice() == expected_cert_sha256)
        .ok_or(DnieError::TokenIdentity)?;

    let (cert, capabilities) = capabilities_from_cert(&selected.der)?;
    if capabilities.is_empty() {
        return Err(DnieError::TokenUnsupported);
    }

    let mut key = DnieSigningKey {
        channel,
        cert,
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

fn open_contact_channel<T: ApduTransport>(
    mut transport: T,
) -> Result<(ActiveChannel<T>, u8), DnieError> {
    #[cfg(feature = "cwa14890")]
    if is_dnie_atr(transport.atr()) || is_ceres_430_atr(transport.atr()) {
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
    Err(DnieError::TokenIdentity)
}

fn capabilities_from_cert(
    cert_der: &[u8],
) -> Result<(Certificate, Vec<SigningCapability>), DnieError> {
    let cert = Certificate::from_der(cert_der).map_err(|_| DnieError::TokenIdentity)?;
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let oid = spki.algorithm.oid;
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or(DnieError::TokenIdentity)?;

    if oid == RSA_OID {
        let rsa = RsaPublicKey::from_pkcs1_der(key_bytes).map_err(|_| DnieError::TokenIdentity)?;
        let bits = rsa.size() * 8;
        if !(2048..=8192).contains(&bits) {
            return Err(DnieError::TokenUnsupported);
        }
        let algs = [
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            SignatureAlgorithm::RsaPkcs1v15Sha384,
            SignatureAlgorithm::RsaPkcs1v15Sha512,
        ];
        return Ok((cert, SigningCapability::for_key_algorithms(&algs)));
    }
    if oid == EC_OID {
        let curve_oid = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
            .ok_or(DnieError::TokenUnsupported)?;
        let alg = if curve_oid == P256_OID {
            SignatureAlgorithm::EcdsaP256Sha256
        } else if curve_oid == P384_OID {
            SignatureAlgorithm::EcdsaP384Sha384
        } else {
            return Err(DnieError::TokenUnsupported);
        };
        return Ok((cert, SigningCapability::for_key_algorithms(&[alg])));
    }
    Ok((cert, Vec::new()))
}

impl<T: ApduTransport> SigningKey for DnieSigningKey<T> {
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
            if is_valid_ecdsa_der(&pso_resp.data) {
                pso_resp.data
            } else {
                ecdsa_fixed_to_der(&pso_resp.data, coord_len)?
            }
        } else {
            pso_resp.data
        };

        verify_digest_signature_pure(&self.cert, algorithm, &digest, &value)?;
        Ok(Signature { algorithm, value })
    }
}

fn verify_digest_signature_pure(
    cert: &Certificate,
    algorithm: SignatureAlgorithm,
    digest: &[u8],
    sig: &[u8],
) -> Result<(), SigningError> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or(SigningError::BackendFailure)?;
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256 => {
            let pk = RsaPublicKey::from_pkcs1_der(key_bytes)
                .map_err(|_| SigningError::BackendFailure)?;
            let vk = pkcs1v15::VerifyingKey::<Sha256>::new(pk);
            let s = pkcs1v15::Signature::try_from(sig).map_err(|_| SigningError::BackendFailure)?;
            vk.verify_prehash(digest, &s)
                .map_err(|_| SigningError::BackendFailure)
        }
        SignatureAlgorithm::RsaPkcs1v15Sha384 => {
            let pk = RsaPublicKey::from_pkcs1_der(key_bytes)
                .map_err(|_| SigningError::BackendFailure)?;
            let vk = pkcs1v15::VerifyingKey::<Sha384>::new(pk);
            let s = pkcs1v15::Signature::try_from(sig).map_err(|_| SigningError::BackendFailure)?;
            vk.verify_prehash(digest, &s)
                .map_err(|_| SigningError::BackendFailure)
        }
        SignatureAlgorithm::RsaPkcs1v15Sha512 => {
            let pk = RsaPublicKey::from_pkcs1_der(key_bytes)
                .map_err(|_| SigningError::BackendFailure)?;
            let vk = pkcs1v15::VerifyingKey::<Sha512>::new(pk);
            let s = pkcs1v15::Signature::try_from(sig).map_err(|_| SigningError::BackendFailure)?;
            vk.verify_prehash(digest, &s)
                .map_err(|_| SigningError::BackendFailure)
        }
        SignatureAlgorithm::EcdsaP256Sha256 => {
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(key_bytes)
                .map_err(|_| SigningError::BackendFailure)?;
            let s = p256::ecdsa::DerSignature::try_from(sig)
                .map_err(|_| SigningError::BackendFailure)?;
            vk.verify_prehash(digest, &s)
                .map_err(|_| SigningError::BackendFailure)
        }
        SignatureAlgorithm::EcdsaP384Sha384 => {
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(key_bytes)
                .map_err(|_| SigningError::BackendFailure)?;
            let s = p384::ecdsa::DerSignature::try_from(sig)
                .map_err(|_| SigningError::BackendFailure)?;
            vk.verify_prehash(digest, &s)
                .map_err(|_| SigningError::BackendFailure)
        }
        _ => Err(SigningError::UnsupportedOperation),
    }
}

fn is_valid_ecdsa_der(sig: &[u8]) -> bool {
    p256::ecdsa::DerSignature::try_from(sig).is_ok()
        || p384::ecdsa::DerSignature::try_from(sig).is_ok()
}

fn ecdsa_fixed_to_der(raw: &[u8], coord_len: usize) -> Result<Vec<u8>, SigningError> {
    firmica_signing::ecdsa_encoding::ecdsa_fixed_to_der(raw, coord_len)
        .map_err(|_| SigningError::BackendFailure)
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
    fn recognizes_dnie_and_ceres_430_atr_signatures_and_rejects_legacy_ceres() {
        let dnie3 = [
            0x3B, 0x7F, 0x96, 0x00, 0x00, 0x00, 0x6A, 0x44, 0x4E, 0x49, 0x65, 0x10, 0x02, 0x4C,
            0x34, 0x01, 0x13, 0x03, 0x90, 0x00,
        ];
        assert!(is_dnie_atr(&dnie3));
        assert!(!is_ceres_430_atr(&dnie3));

        // Official FNMT CERES 4.30 ATR (`3B 7F 96 00 00 00 6A 46 4E 4D 54 ... 04 30 03 90 00`)
        let ceres_430 = [
            0x3B, 0x7F, 0x96, 0x00, 0x00, 0x00, 0x6A, 0x46, 0x4E, 0x4D, 0x54, 0x00, 0x00, 0x00,
            0x00, 0x04, 0x30, 0x03, 0x90, 0x00,
        ];
        assert!(is_ceres_430_atr(&ceres_430));
        assert_eq!(ceres_version(&ceres_430), Some((0x04, 0x30)));
        assert!(!is_dnie_atr(&ceres_430));

        // CERES 4.31 and 5.00 also match >= 4.30
        let mut ceres_431 = ceres_430;
        ceres_431[16] = 0x31;
        assert!(is_ceres_430_atr(&ceres_431));
        let mut ceres_500 = ceres_430;
        ceres_500[15] = 0x05;
        ceres_500[16] = 0x00;
        assert!(is_ceres_430_atr(&ceres_500));

        // Legacy CERES 4.20 and 3.00 must fail closed (proprietary CLA 0x90, not CWA-14890)
        let mut ceres_420 = ceres_430;
        ceres_420[16] = 0x20;
        assert!(!is_ceres_430_atr(&ceres_420));
        assert_eq!(ceres_version(&ceres_420), Some((0x04, 0x20)));

        let mut ceres_300 = ceres_430;
        ceres_300[15] = 0x03;
        ceres_300[16] = 0x00;
        assert!(!is_ceres_430_atr(&ceres_300));

        // Wrong trailing status or wrong length must fail closed
        let mut burned = ceres_430;
        burned[18] = 0x65;
        burned[19] = 0x81;
        assert!(!is_ceres_430_atr(&burned));
        assert!(!is_dnie_atr(&[0x3B, 0x80, 0x80, 0x01, 0x01]));
        assert!(!is_ceres_430_atr(&[0x3B, 0x80, 0x80, 0x01, 0x01]));
    }
}
