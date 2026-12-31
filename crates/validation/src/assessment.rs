use super::restrictions::restrictions;
use der::{
    asn1::{ObjectIdentifier, UintRef},
    Decode, Encode, Sequence,
};
use firmica_signing::{certificate_fingerprint, limits::MAX_CERTIFICATE_BYTES};
use std::time::SystemTime;
use x509_cert::{spki::SubjectPublicKeyInfoOwned, Certificate};

/// Checks deliberately outside the local assessment's scope.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum UncheckedCheck {
    /// The issuer's signature over this certificate has not been verified.
    CertificateSignature,
    /// No certification path to a configured trust anchor has been validated.
    CertificationPath,
    /// No OCSP or CRL evidence has been checked.
    Revocation,
    /// No trusted-list or legal qualification assessment has been performed.
    Qualification,
}

/// Conditions that block local document signing without claiming a trust decision.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Restriction {
    /// The assessment time precedes the certificate's notBefore value.
    #[error("certificate is not yet valid")]
    NotYetValid,
    /// The assessment time follows the certificate's notAfter value.
    #[error("certificate has expired")]
    Expired,
    /// Basic constraints or key usage designate a certification authority key.
    #[error("CA keys are not permitted for document signing")]
    CertificateAuthority,
    /// KU omits both signing bits or the certificate declares the DNIe authentication policy.
    #[error("key usage does not permit document signing")]
    KeyUsage,
    /// EKU is present without a recognized document-signing purpose or anyExtendedKeyUsage.
    #[error("extended key usage does not permit document signing")]
    ExtendedKeyUsage,
    /// A critical extension has not been processed by this assessment.
    #[error("certificate has an unhandled critical extension")]
    UnhandledCriticalExtension,
    /// The private-key usage period has not begun.
    #[error("private-key usage period has not begun")]
    PrivateKeyNotYetValid,
    /// The private-key usage period has ended.
    #[error("private-key usage period has ended")]
    PrivateKeyExpired,
}

/// Failures to obtain a reliable local assessment; contains no certificate data.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AssessmentError {
    /// Encoded certificate exceeds the bound checked before parsing.
    #[error("certificate exceeds the assessment size limit")]
    InputTooLarge,
    /// Invalid DER, duplicate extensions, malformed processed constraints or inverted dates.
    #[error("invalid certificate or signing constraints")]
    InvalidCertificate,
}

/// Parsed X.509 `KeyUsage` extension bits reported by [`CertificateAssessment`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct KeyUsageFlags {
    /// `digitalSignature` (bit 0).
    pub digital_signature: bool,
    /// `nonRepudiation` / `contentCommitment` (bit 1).
    pub non_repudiation: bool,
    /// `keyEncipherment` (bit 2).
    pub key_encipherment: bool,
    /// `dataEncipherment` (bit 3).
    pub data_encipherment: bool,
    /// `keyAgreement` (bit 4).
    pub key_agreement: bool,
    /// `keyCertSign` (bit 5).
    pub key_cert_sign: bool,
    /// `cRLSign` (bit 6).
    pub crl_sign: bool,
    /// `encipherOnly` (bit 7).
    pub encipher_only: bool,
    /// `decipherOnly` (bit 8).
    pub decipher_only: bool,
}

/// Declared ETSI EN 319 412-5 `id-etsi-qcs-QcType` (`0.4.0.1862.1.6`) claim.
///
/// Unverified certificate statement; does not establish legal qualification or trust.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum QcType {
    /// Electronic signature (`id-etsi-qct-esign`, `0.4.0.1862.1.6.1`).
    Esign,
    /// Electronic seal (`id-etsi-qct-eseal`, `0.4.0.1862.1.6.2`).
    Eseal,
    /// Website authentication (`id-etsi-qct-web`, `0.4.0.1862.1.6.3`).
    Web,
}

/// Immutable certificate claims and local restrictions at one instant.
///
/// Deliberately has no `Debug` implementation to avoid logging personal names.
pub struct CertificateAssessment {
    subject: String,
    issuer: String,
    subject_name: Option<String>,
    subject_organization: Option<String>,
    subject_given_name: Option<String>,
    subject_surname: Option<String>,
    subject_serial_number: Option<String>,
    issuer_name: Option<String>,
    serial: Vec<u8>,
    fingerprint: [u8; 32],
    sha1_fingerprint: [u8; 20],
    subject_attributes: Vec<(String, String)>,
    issuer_attributes: Vec<(String, String)>,
    not_before: SystemTime,
    not_after: SystemTime,
    assessed_at: SystemTime,
    key_usage: Option<KeyUsageFlags>,
    extended_key_usages: Vec<String>,
    policy_oids: Vec<String>,
    is_qualified: bool,
    is_qscd: bool,
    qc_types: Vec<QcType>,
    ocsp_urls: Vec<String>,
    crl_urls: Vec<String>,
    ca_issuer_urls: Vec<String>,
    rsa_modulus_bits: Option<u32>,
    restrictions: Vec<Restriction>,
}

impl CertificateAssessment {
    /// Claimed subject in RFC 4514 form. Treat as untrusted display text.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Claimed issuer in RFC 4514 form; does not establish a certification path.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Common name or organization claimed by the subject, without other DN fields.
    pub fn subject_name(&self) -> Option<&str> {
        self.subject_name.as_deref()
    }

    /// Organization (`O`) claimed by the subject, when present.
    pub fn subject_organization(&self) -> Option<&str> {
        self.subject_organization.as_deref()
    }

    /// Given name (`givenName`) claimed by the subject, when present.
    pub fn subject_given_name(&self) -> Option<&str> {
        self.subject_given_name.as_deref()
    }

    /// Surname (`SN`) claimed by the subject, when present.
    pub fn subject_surname(&self) -> Option<&str> {
        self.subject_surname.as_deref()
    }

    /// Subject serial number (`serialNumber`, e.g. national ID claim), when present.
    pub fn subject_serial_number(&self) -> Option<&str> {
        self.subject_serial_number.as_deref()
    }

    /// Common name or organization claimed by the issuer, without other DN fields.
    pub fn issuer_name(&self) -> Option<&str> {
        self.issuer_name.as_deref()
    }

    /// Unsigned, big-endian serial bytes as represented by the X.509 parser.
    pub fn serial(&self) -> &[u8] {
        &self.serial
    }

    /// SHA-256 of the exact, complete DER certificate, suitable for review binding.
    pub fn fingerprint(&self) -> &[u8; 32] {
        &self.fingerprint
    }

    /// SHA-1 of the exact DER certificate, used only for legacy `thumbprint:sha-1:` selection filters.
    pub fn sha1_fingerprint(&self) -> &[u8; 20] {
        &self.sha1_fingerprint
    }

    /// Parsed `(oid, value)` RDN attribute pairs from the subject DN (for RFC 2254 filter matching).
    pub fn subject_attributes(&self) -> &[(String, String)] {
        &self.subject_attributes
    }

    /// Parsed `(oid, value)` RDN attribute pairs from the issuer DN (for RFC 2254 filter matching).
    pub fn issuer_attributes(&self) -> &[(String, String)] {
        &self.issuer_attributes
    }

    /// Inclusive start of the claimed certificate validity period.
    pub fn not_before(&self) -> SystemTime {
        self.not_before
    }

    /// Inclusive end of the claimed certificate validity period.
    pub fn not_after(&self) -> SystemTime {
        self.not_after
    }

    /// Clock instant supplied to [`assess_document_signing`].
    pub fn assessed_at(&self) -> SystemTime {
        self.assessed_at
    }

    /// Parsed X.509 `KeyUsage` extension bits, when the extension is present.
    pub fn key_usage(&self) -> Option<KeyUsageFlags> {
        self.key_usage
    }

    /// Dotted OIDs declared in the `ExtendedKeyUsage` extension, when present.
    pub fn extended_key_usages(&self) -> &[String] {
        &self.extended_key_usages
    }

    /// Dotted OIDs declared in the non-critical `CertificatePolicies` extension.
    pub fn policy_oids(&self) -> &[String] {
        &self.policy_oids
    }

    /// Whether the certificate carries the unverified `id-etsi-qcs-QcCompliance` QCStatement claim.
    ///
    /// Used only for AutoFirma `qualified:` / `nonqualified:` certificate selection filters;
    /// does not establish legal qualification or issuer trust.
    pub fn is_qualified(&self) -> bool {
        self.is_qualified
    }

    /// Whether the certificate carries the unverified `id-etsi-qcs-QcSSCD` QCStatement claim.
    ///
    /// Used only for AutoFirma `sscd:` certificate selection filters; does not establish
    /// hardware custody or legal qualification.
    pub fn is_qscd(&self) -> bool {
        self.is_qscd
    }

    /// Declared ETSI EN 319 412-5 `QcType` values (`esign`, `eseal`, `web`), when present.
    ///
    /// Unverified certificate statements; useful for distinguishing QES (`Esign`) from
    /// electronic seals (`Eseal`) and website certificates (`Web`).
    pub fn qc_types(&self) -> &[QcType] {
        &self.qc_types
    }

    /// RSA public-key modulus length in bits when the certificate uses an RSA key.
    ///
    /// Returns `None` for non-RSA keys (such as ECDSA) or malformed RSA public-key encodings.
    pub fn rsa_modulus_bits(&self) -> Option<u32> {
        self.rsa_modulus_bits
    }

    /// Whether the certificate declares the Spanish DNIe authentication policy
    /// (`2.16.724.1.2.2.2.4`).
    pub fn is_dnie_auth(&self) -> bool {
        self.policy_oids
            .iter()
            .any(|oid| oid == "2.16.724.1.2.2.2.4")
    }

    /// Whether the certificate subject carries an X.509 `pseudonym` attribute (`2.5.4.65`).
    pub fn is_pseudonym(&self) -> bool {
        self.subject_attributes
            .iter()
            .any(|(oid, _)| oid == "2.5.4.65")
    }

    /// Whether the certificate's `KeyUsage` extension sets the `nonRepudiation`
    /// (`contentCommitment`, bit 1) flag.
    pub fn has_non_repudiation(&self) -> bool {
        self.key_usage.is_some_and(|ku| ku.non_repudiation)
    }

    /// Whether the certificate is usable as a client authentication certificate (`authcert:` filter):
    /// declares `id-kp-clientAuth` (`1.3.6.1.5.5.7.3.2`) or DNIe authentication policy
    /// (`2.16.724.1.2.2.2.4`), or has `digitalSignature` without CA key-signing or conflicting EKU.
    pub fn is_auth_certificate(&self) -> bool {
        if self
            .restrictions
            .contains(&Restriction::CertificateAuthority)
            || !self.key_usage.is_none_or(|ku| ku.digital_signature)
        {
            return false;
        }
        if self
            .extended_key_usages
            .iter()
            .any(|oid| oid == "1.3.6.1.5.5.7.3.2")
            || self
                .policy_oids
                .iter()
                .any(|oid| oid == "2.16.724.1.2.2.2.4")
        {
            return true;
        }
        self.extended_key_usages.is_empty()
    }

    /// Declared `id-ad-ocsp` HTTP(S) responder URLs from `AuthorityInfoAccess` (read-only metadata).
    pub fn ocsp_urls(&self) -> &[String] {
        &self.ocsp_urls
    }

    /// Declared HTTP(S) CRL distribution point URLs from `CRLDistributionPoints` (read-only metadata).
    pub fn crl_urls(&self) -> &[String] {
        &self.crl_urls
    }

    /// Declared `id-ad-caIssuers` HTTP(S) URLs from `AuthorityInfoAccess` (read-only metadata).
    pub fn ca_issuer_urls(&self) -> &[String] {
        &self.ca_issuer_urls
    }

    /// All detected local restrictions, without duplicates.
    pub fn restrictions(&self) -> &[Restriction] {
        &self.restrictions
    }

    /// Whether local constraints permit signing at the assessment instant.
    /// This does not establish trust, revocation status or authorization.
    pub fn permits_local_signing(&self) -> bool {
        self.restrictions.is_empty()
    }

    /// Unperformed checks that must remain visible when presenting the assessment.
    pub fn unchecked_checks(&self) -> &'static [UncheckedCheck] {
        &[
            UncheckedCheck::CertificateSignature,
            UncheckedCheck::CertificationPath,
            UncheckedCheck::Revocation,
            UncheckedCheck::Qualification,
        ]
    }
}

/// Assess a leaf at an explicit clock instant without authorizing a signature.
///
/// Reassess immediately before signing; an assessment is not a durable permission.
/// Validity and private-key usage endpoints are inclusive, with the supplied clock's
/// precision. Unknown noncritical extensions are ignored. Known constraints are
/// parsed regardless of criticality. Malformed constraints never become permission.
///
/// # Errors
/// Returns an error for oversize/noncanonical DER, any duplicate extension, an empty
/// KU/EKU/private-key period, malformed noncritical certificate policies, negative serial,
/// or inverted validity/usage periods. Other blocking conditions are retained in
/// [`CertificateAssessment::restrictions`]. The parser's UTCTime support begins in 1970.
pub fn assess_document_signing(
    encoded: &[u8],
    now: SystemTime,
) -> Result<CertificateAssessment, AssessmentError> {
    use AssessmentError::InvalidCertificate;
    if encoded.len() > MAX_CERTIFICATE_BYTES {
        return Err(AssessmentError::InputTooLarge);
    }
    let certificate = Certificate::from_der(encoded).map_err(|_| InvalidCertificate)?;
    if certificate.to_der().map_err(|_| InvalidCertificate)? != encoded {
        return Err(InvalidCertificate);
    }
    let tbs = &certificate.tbs_certificate;
    // x509-cert also decodes negative serials for compatibility. Do not expose
    // their two's-complement bytes as an unsigned serial in the review metadata.
    let serial_der = tbs.serial_number.to_der().map_err(|_| InvalidCertificate)?;
    let serial = UintRef::from_der(&serial_der).map_err(|_| InvalidCertificate)?;
    let not_before = tbs.validity.not_before.to_system_time();
    let not_after = tbs.validity.not_after.to_system_time();
    if not_before > not_after {
        return Err(InvalidCertificate);
    }
    let sha1_fingerprint: [u8; 20] = {
        use sha1::Digest as _;
        sha1::Sha1::digest(encoded).into()
    };
    let report = restrictions(tbs, not_before, not_after, now)?;
    Ok(CertificateAssessment {
        subject: tbs.subject.to_string(),
        issuer: tbs.issuer.to_string(),
        subject_name: display_name(&tbs.subject),
        subject_organization: rdn_attribute(&tbs.subject, "2.5.4.10"),
        subject_given_name: rdn_attribute(&tbs.subject, "2.5.4.42"),
        subject_surname: rdn_attribute(&tbs.subject, "2.5.4.4"),
        subject_serial_number: rdn_attribute(&tbs.subject, "2.5.4.5"),
        issuer_name: display_name(&tbs.issuer),
        serial: serial.as_bytes().to_vec(),
        fingerprint: certificate_fingerprint(encoded),
        sha1_fingerprint,
        subject_attributes: rdn_attributes(&tbs.subject),
        issuer_attributes: rdn_attributes(&tbs.issuer),
        not_before,
        not_after,
        assessed_at: now,
        key_usage: report.key_usage,
        extended_key_usages: report.extended_key_usages,
        policy_oids: report.policy_oids,
        is_qualified: report.is_qualified,
        is_qscd: report.is_qscd,
        qc_types: report.qc_types,
        ocsp_urls: report.ocsp_urls,
        crl_urls: report.crl_urls,
        ca_issuer_urls: report.ca_issuer_urls,
        rsa_modulus_bits: parse_rsa_modulus_bits(&tbs.subject_public_key_info),
        restrictions: report.restrictions,
    })
}

#[derive(Sequence)]
struct RsaPublicKeyRef<'a> {
    modulus: UintRef<'a>,
    _exponent: UintRef<'a>,
}

fn parse_rsa_modulus_bits(spki: &SubjectPublicKeyInfoOwned) -> Option<u32> {
    const RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
    const RSA_PSS_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
    if spki.algorithm.oid != RSA_OID && spki.algorithm.oid != RSA_PSS_OID {
        return None;
    }
    let key_bytes = spki.subject_public_key.as_bytes()?;
    let public_key = RsaPublicKeyRef::from_der(key_bytes).ok()?;
    let bytes = public_key.modulus.as_bytes();
    let first = *bytes.first()?;
    if first == 0 {
        return None;
    }
    (bytes.len() as u32)
        .checked_mul(8)?
        .checked_sub(first.leading_zeros())
}

/// Decode an RFC 5280 `DirectoryString` or `IA5String` RDN attribute value, including
/// legacy `TeletexString` (`T61String`) and `BMPString` (UTF-16BE) used by older Spanish/EU CAs.
fn decode_rdn_string(value: &der::Any) -> Option<String> {
    use der::asn1::{Ia5StringRef, PrintableStringRef, TeletexStringRef, Utf8StringRef};
    use der::{Tag, Tagged};

    if let Ok(s) = value.decode_as::<Utf8StringRef<'_>>() {
        return Some(s.as_str().to_owned());
    }
    if let Ok(s) = value.decode_as::<PrintableStringRef<'_>>() {
        return Some(s.as_str().to_owned());
    }
    if let Ok(s) = value.decode_as::<Ia5StringRef<'_>>() {
        return Some(s.as_str().to_owned());
    }
    if let Ok(s) = value.decode_as::<TeletexStringRef<'_>>() {
        // Legacy CAs commonly store Latin-1 bytes in T61String/TeletexString.
        return Some(s.as_bytes().iter().map(|&b| char::from(b)).collect());
    }
    // ASN.1 BMPString (Universal tag 30 = 0x1E): big-endian UCS-2 / UTF-16 code units.
    if value.tag() == Tag::BmpString {
        let raw = value.value();
        if raw.len().is_multiple_of(2) {
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .collect();
            if let Ok(decoded) = String::from_utf16(&units) {
                return Some(decoded);
            }
        }
    }
    None
}

fn rdn_attributes(name: &x509_cert::name::Name) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    for field in name.0.iter().flat_map(|rdn| rdn.0.iter()) {
        if let Some(value) = decode_rdn_string(&field.value) {
            let text = value.split_whitespace().collect::<Vec<_>>().join(" ");
            if !text.is_empty() {
                attrs.push((field.oid.to_string(), text));
            }
        }
    }
    attrs
}

fn display_name(name: &x509_cert::name::Name) -> Option<String> {
    rdn_attribute(name, "2.5.4.3").or_else(|| rdn_attribute(name, "2.5.4.10"))
}

fn rdn_attribute(name: &x509_cert::name::Name, oid: &str) -> Option<String> {
    use der::asn1::ObjectIdentifier;
    let target = ObjectIdentifier::new_unwrap(oid);
    for field in name
        .0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .filter(|field| field.oid == target)
    {
        if let Some(value) = decode_rdn_string(&field.value) {
            let text = value.split_whitespace().collect::<Vec<_>>().join(" ");
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    None
}
