//! Parser for EU eSignature DSS / ETSI TS 119 172-1 XML validation policy files
//! (`<ConstraintsParameters xmlns="http://dss.esig.europa.eu/validation/policy">`).
//!
//! Translates the complete EU DSS `constraint.xml` schema—`<ContainerConstraints>`,
//! `<SignatureConstraints>`, `<CounterSignatureConstraints>`, `<TimestampConstraints>`,
//! `<RevocationConstraints>`, `<EvidenceRecordConstraints>`, `<Model>`, `<eIDAS>`, and
//! global plus per-context `<Cryptographic>` sections—into Firmica's
//! [`EtsiValidationPolicy`] and structured constraint objects.
//!
//! Strictly offline: rejects DTDs/entities, enforces size and node limits, and performs
//! no network or filesystem I/O.

use crate::{
    chain::ValidationModel,
    crypto_policy::{CryptoValidationPolicy, RsaKeySizeRule},
    etsi_engine::{ConstraintLevel, EtsiValidationPolicy},
    time::parse_iso8601_time,
};
use firmica_signing::DigestAlgorithm;
use roxmltree::{Document, Node, ParsingOptions};
use std::time::{Duration, SystemTime};

/// Official EU eSignature DSS XML validation policy namespace URI.
pub const DSS_POLICY_NS: &str = "http://dss.esig.europa.eu/validation/policy";

/// Maximum accepted XML validation policy document size (2 MiB).
pub const MAX_POLICY_XML_BYTES: usize = 2 * 1024 * 1024;

/// Failure to parse an XML validation policy file.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ValidationPolicyXmlError {
    /// Policy XML is empty or exceeds [`MAX_POLICY_XML_BYTES`].
    #[error("validation policy XML exceeds size limit")]
    InputTooLarge,
    /// Malformed XML, forbidden DTD/entity, missing `<ConstraintsParameters>`, or invalid level/date.
    #[error("invalid XML validation policy")]
    InvalidXml,
    /// Unrecognized constraint level or unsupported policy schema.
    #[error("unsupported XML validation policy")]
    Unsupported,
}

/// Multi-value XML constraint pairing an enforcement [`ConstraintLevel`] with accepted identifiers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MultiValueConstraint {
    /// Enforcement level (`IGNORE` by default when absent from `constraint.xml`).
    pub level: ConstraintLevel,
    /// Accepted values (`<Id>...</Id>`).
    pub values: Vec<String>,
}

impl MultiValueConstraint {
    /// Construct an ignored empty constraint.
    pub fn ignored() -> Self {
        Self {
            level: ConstraintLevel::Ignore,
            values: Vec::new(),
        }
    }

    /// True when the constraint is active (`level != Ignore`) and specifies at least one value.
    pub fn is_active(&self) -> bool {
        self.level != ConstraintLevel::Ignore && !self.values.is_empty()
    }
}

/// Parsed `<ContainerConstraints>` from EU DSS `constraint.xml` (for ASiC-S / ASiC-E).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainerConstraints {
    /// Acceptable ASiC container types (e.g. `ASiC-S`, `ASiC-E`).
    pub acceptable_container_types: MultiValueConstraint,
    /// Require ZIP archive comment to be present.
    pub zip_comment_present: ConstraintLevel,
    /// Acceptable ZIP archive comment values.
    pub acceptable_zip_comment: MultiValueConstraint,
    /// Require `mimetype` entry to be present.
    pub mime_type_file_present: ConstraintLevel,
    /// Acceptable `mimetype` entry content strings.
    pub acceptable_mime_type_file_content: MultiValueConstraint,
    /// Require `META-INF/*manifest*.xml` to be present (ASiC-E).
    pub manifest_file_present: ConstraintLevel,
    /// Require signed files to be present inside the container.
    pub signed_files_present: ConstraintLevel,
    /// Require all container payload files to be covered by a signature.
    pub all_files_signed: ConstraintLevel,
}

impl Default for ContainerConstraints {
    fn default() -> Self {
        Self {
            acceptable_container_types: MultiValueConstraint::ignored(),
            zip_comment_present: ConstraintLevel::Ignore,
            acceptable_zip_comment: MultiValueConstraint::ignored(),
            mime_type_file_present: ConstraintLevel::Ignore,
            acceptable_mime_type_file_content: MultiValueConstraint::ignored(),
            manifest_file_present: ConstraintLevel::Ignore,
            signed_files_present: ConstraintLevel::Ignore,
            all_files_signed: ConstraintLevel::Ignore,
        }
    }
}

/// Parsed `<SigningCertificate>` constraints from `<BasicSignatureConstraints>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SigningCertificateConstraints {
    /// Signing certificate recognition / parsing level.
    pub recognition: ConstraintLevel,
    /// Signing certificate issuer signature check level.
    pub signature: ConstraintLevel,
    /// Signing certificate expiration check level.
    pub not_expired: ConstraintLevel,
    /// Acceptable X.509 KeyUsage bit names (e.g. `nonRepudiation`, `digitalSignature`).
    pub key_usage: MultiValueConstraint,
    /// Acceptable X.509 ExtendedKeyUsage OIDs or names.
    pub extended_key_usage: MultiValueConstraint,
    /// Acceptable X.509 CertificatePolicies OIDs.
    pub policy_ids: MultiValueConstraint,
    /// Require QCStatements extension / qualified status.
    pub qc_statements: ConstraintLevel,
    /// Require certificate qualification under a Trusted List.
    pub qualification: ConstraintLevel,
    /// Require QSCD / SSCD support (`QcSSCD`).
    pub qscd: ConstraintLevel,
    /// Require certificate to belong to a natural (`ForESig`) or legal (`ForESeal`) person.
    pub natural_or_legal_person: MultiValueConstraint,
    /// Forbidden X.509 extension OIDs on the signing certificate.
    pub forbidden_extensions: MultiValueConstraint,
    /// Required Subject DN `CN` values.
    pub common_name: MultiValueConstraint,
    /// Required Subject DN `O` (organization) values.
    pub organization_name: MultiValueConstraint,
    /// Required Subject DN `OU` values.
    pub organizational_unit: MultiValueConstraint,
    /// Required Subject DN `C` (country) values.
    pub country: MultiValueConstraint,
    /// Required Subject DN `serialNumber` values.
    pub serial_number_present: ConstraintLevel,
    /// Certificate policy OIDs / extensions permitted to skip revocation checking.
    pub revocation_data_skip: MultiValueConstraint,
}

impl Default for SigningCertificateConstraints {
    fn default() -> Self {
        Self {
            recognition: ConstraintLevel::Fail,
            signature: ConstraintLevel::Fail,
            not_expired: ConstraintLevel::Fail,
            key_usage: MultiValueConstraint::ignored(),
            extended_key_usage: MultiValueConstraint::ignored(),
            policy_ids: MultiValueConstraint::ignored(),
            qc_statements: ConstraintLevel::Ignore,
            qualification: ConstraintLevel::Ignore,
            qscd: ConstraintLevel::Ignore,
            natural_or_legal_person: MultiValueConstraint::ignored(),
            forbidden_extensions: MultiValueConstraint::ignored(),
            common_name: MultiValueConstraint::ignored(),
            organization_name: MultiValueConstraint::ignored(),
            organizational_unit: MultiValueConstraint::ignored(),
            country: MultiValueConstraint::ignored(),
            serial_number_present: ConstraintLevel::Ignore,
            revocation_data_skip: MultiValueConstraint::ignored(),
        }
    }
}

/// Parsed `<CACertificate>` constraints from `<BasicSignatureConstraints>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaCertificateConstraints {
    /// CA certificate signature check level.
    pub signature: ConstraintLevel,
    /// CA certificate expiration check level.
    pub not_expired: ConstraintLevel,
    /// CA basic constraints (`cA = true`) enforcement level.
    pub ca: ConstraintLevel,
    /// Optional maximum path length allowed on intermediate CA chains.
    pub max_path_length: Option<u32>,
    /// Enforcement level for `max_path_length`.
    pub max_path_length_level: ConstraintLevel,
}

impl Default for CaCertificateConstraints {
    fn default() -> Self {
        Self {
            signature: ConstraintLevel::Fail,
            not_expired: ConstraintLevel::Fail,
            ca: ConstraintLevel::Fail,
            max_path_length: None,
            max_path_length_level: ConstraintLevel::Ignore,
        }
    }
}

/// Parsed `<SignedAttributes>` constraints from `<SignatureConstraints>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedAttributesConstraints {
    /// Require signing-certificate signed attribute.
    pub signing_certificate_present: ConstraintLevel,
    /// Require certificate digest inside signing-certificate attribute.
    pub cert_digest_present: ConstraintLevel,
    /// Require certificate digest match.
    pub cert_digest_match: ConstraintLevel,
    /// Require signing-time signed attribute.
    pub signing_time: ConstraintLevel,
    /// Acceptable `content-type` OIDs / MIME types.
    pub content_type: MultiValueConstraint,
    /// Acceptable `content-hints` values.
    pub content_hints: MultiValueConstraint,
    /// Acceptable `CommitmentTypeIndication` URIs / OIDs.
    pub commitment_type_indication: MultiValueConstraint,
    /// Require signer production place / location attribute.
    pub signer_location: ConstraintLevel,
    /// Acceptable claimed signer roles.
    pub claimed_roles: MultiValueConstraint,
    /// Acceptable certified signer roles.
    pub certified_roles: MultiValueConstraint,
}

impl Default for SignedAttributesConstraints {
    fn default() -> Self {
        Self {
            signing_certificate_present: ConstraintLevel::Ignore,
            cert_digest_present: ConstraintLevel::Ignore,
            cert_digest_match: ConstraintLevel::Ignore,
            signing_time: ConstraintLevel::Ignore,
            content_type: MultiValueConstraint::ignored(),
            content_hints: MultiValueConstraint::ignored(),
            commitment_type_indication: MultiValueConstraint::ignored(),
            signer_location: ConstraintLevel::Ignore,
            claimed_roles: MultiValueConstraint::ignored(),
            certified_roles: MultiValueConstraint::ignored(),
        }
    }
}

/// Parsed `<UnsignedAttributes>` constraints from `<SignatureConstraints>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnsignedAttributesConstraints {
    /// Enforcement level when counter-signatures are present / required.
    pub counter_signature: ConstraintLevel,
}

impl Default for UnsignedAttributesConstraints {
    fn default() -> Self {
        Self {
            counter_signature: ConstraintLevel::Ignore,
        }
    }
}

/// Parsed `<SignatureConstraints>` section of EU DSS `constraint.xml`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignaturePolicyConstraints {
    /// Structural schema/syntax validation level.
    pub structural_validation: ConstraintLevel,
    /// Full list of acceptable signature policy identifiers (`ANY_POLICY`, `NO_POLICY`, OIDs, URIs).
    pub acceptable_policies: MultiValueConstraint,
    /// Require signature policy document to be available when referenced.
    pub policy_available: ConstraintLevel,
    /// Require signature policy document hash to match.
    pub policy_hash_match: ConstraintLevel,
    /// Require SignaturePolicyStore attribute.
    pub policy_store: ConstraintLevel,
    /// Acceptable SignaturePolicy `SPURI` qualifier URLs.
    pub acceptable_policy_spuri: MultiValueConstraint,
    /// Acceptable AdES signature format/level names (e.g. `CAdES-BASELINE-B`, `PAdES-BASELINE-LTA`).
    pub acceptable_formats: MultiValueConstraint,
    /// Signing certificate constraints.
    pub signing_certificate: SigningCertificateConstraints,
    /// CA certificate constraints.
    pub ca_certificate: CaCertificateConstraints,
    /// Signed attributes constraints.
    pub signed_attributes: SignedAttributesConstraints,
    /// Unsigned attributes constraints.
    pub unsigned_attributes: UnsignedAttributesConstraints,
    /// Optional per-context cryptographic policy override for `<SignatureConstraints>`.
    pub crypto_policy: Option<CryptoValidationPolicy>,
    /// Optional per-context cryptographic policy override for `<CACertificate>`.
    pub ca_crypto_policy: Option<CryptoValidationPolicy>,
}

impl Default for SignaturePolicyConstraints {
    fn default() -> Self {
        Self {
            structural_validation: ConstraintLevel::Warn,
            acceptable_policies: MultiValueConstraint::ignored(),
            policy_available: ConstraintLevel::Ignore,
            policy_hash_match: ConstraintLevel::Ignore,
            policy_store: ConstraintLevel::Ignore,
            acceptable_policy_spuri: MultiValueConstraint::ignored(),
            acceptable_formats: MultiValueConstraint::ignored(),
            signing_certificate: SigningCertificateConstraints::default(),
            ca_certificate: CaCertificateConstraints::default(),
            signed_attributes: SignedAttributesConstraints::default(),
            unsigned_attributes: UnsignedAttributesConstraints::default(),
            crypto_policy: None,
            ca_crypto_policy: None,
        }
    }
}

/// Parsed `<CounterSignatureConstraints>` section of EU DSS `constraint.xml`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CounterSignatureConstraints {
    /// Acceptable counter-signature formats.
    pub acceptable_formats: MultiValueConstraint,
    /// Optional cryptographic policy override for counter-signatures.
    pub crypto_policy: Option<CryptoValidationPolicy>,
}

impl Default for CounterSignatureConstraints {
    fn default() -> Self {
        Self {
            acceptable_formats: MultiValueConstraint::ignored(),
            crypto_policy: None,
        }
    }
}

/// Parsed `<TimestampConstraints>` section of EU DSS `constraint.xml`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimestampConstraints {
    /// Maximum allowed delay between claimed `signing-time` and signature timestamp `genTime`.
    pub timestamp_delay: Option<Duration>,
    /// Enforcement level for `timestamp_delay`.
    pub timestamp_delay_level: ConstraintLevel,
    /// Require revocation time to be compared against Best Signature Time.
    pub revocation_time_against_best_signature_time: ConstraintLevel,
    /// Require Best Signature Time to precede signing certificate `notAfter`.
    pub best_signature_time_before_cert_expiration: ConstraintLevel,
    /// Require timestamp coherence (content-TS <= sig-TS <= archive-TS).
    pub coherence: ConstraintLevel,
    /// Require `TSTInfo.tsa` GeneralName to be present.
    pub tsa_general_name_present: ConstraintLevel,
    /// Require `TSTInfo.tsa` content to match TSA certificate subject.
    pub tsa_general_name_content_match: ConstraintLevel,
    /// Require `TSTInfo.tsa` RDN order to match TSA certificate subject.
    pub tsa_general_name_order_match: ConstraintLevel,
    /// Require valid CAdES `ats-hash-index` / `ats-hash-index-v3`.
    pub ats_hash_index: ConstraintLevel,
    /// Optional cryptographic policy override for timestamps.
    pub crypto_policy: Option<CryptoValidationPolicy>,
}

impl Default for TimestampConstraints {
    fn default() -> Self {
        Self {
            timestamp_delay: None,
            timestamp_delay_level: ConstraintLevel::Ignore,
            revocation_time_against_best_signature_time: ConstraintLevel::Fail,
            best_signature_time_before_cert_expiration: ConstraintLevel::Fail,
            coherence: ConstraintLevel::Fail,
            tsa_general_name_present: ConstraintLevel::Ignore,
            tsa_general_name_content_match: ConstraintLevel::Ignore,
            tsa_general_name_order_match: ConstraintLevel::Ignore,
            ats_hash_index: ConstraintLevel::Ignore,
            crypto_policy: None,
        }
    }
}

/// Parsed `<RevocationConstraints>` section of EU DSS `constraint.xml`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevocationConstraints {
    /// Enforcement level when a responder returns `unknown`.
    pub unknown_status: ConstraintLevel,
    /// Enforcement level requiring German `OCSPCertHash` (`1.3.36.8.3.13`) extension.
    pub ocsp_cert_hash_present: ConstraintLevel,
    /// Enforcement level requiring `OCSPCertHash` digest match.
    pub ocsp_cert_hash_match: ConstraintLevel,
    /// Enforcement level when an OCSP responder signs its own revocation response.
    pub self_issued_ocsp: ConstraintLevel,
    /// Enforcement level for `RevocationFreshness`.
    pub revocation_freshness_level: ConstraintLevel,
    /// Enforcement level for `RevocationFreshnessNextUpdate`.
    pub revocation_freshness_next_update_level: ConstraintLevel,
    /// Certificate policy OIDs / extension OIDs permitted to skip revocation checks.
    pub revocation_skip: MultiValueConstraint,
    /// Optional cryptographic policy override for CRL/OCSP verification.
    pub crypto_policy: Option<CryptoValidationPolicy>,
}

impl Default for RevocationConstraints {
    fn default() -> Self {
        Self {
            unknown_status: ConstraintLevel::Fail,
            ocsp_cert_hash_present: ConstraintLevel::Ignore,
            ocsp_cert_hash_match: ConstraintLevel::Ignore,
            self_issued_ocsp: ConstraintLevel::Warn,
            revocation_freshness_level: ConstraintLevel::Ignore,
            revocation_freshness_next_update_level: ConstraintLevel::Ignore,
            revocation_skip: MultiValueConstraint::ignored(),
            crypto_policy: None,
        }
    }
}

/// Parsed `<EvidenceRecordConstraints>` section of EU DSS `constraint.xml`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceRecordConstraints {
    /// Require covered data object existence.
    pub data_object_existence: ConstraintLevel,
    /// Require covered data object digest integrity.
    pub data_object_intact: ConstraintLevel,
    /// Require referenced data object to be found.
    pub data_object_found: ConstraintLevel,
    /// Require data object group consistency.
    pub data_object_group: ConstraintLevel,
    /// Require hash-tree renewal verification.
    pub hash_tree_renewal: ConstraintLevel,
    /// Optional cryptographic policy override for Evidence Records.
    pub crypto_policy: Option<CryptoValidationPolicy>,
}

impl Default for EvidenceRecordConstraints {
    fn default() -> Self {
        Self {
            data_object_existence: ConstraintLevel::Fail,
            data_object_intact: ConstraintLevel::Fail,
            data_object_found: ConstraintLevel::Fail,
            data_object_group: ConstraintLevel::Warn,
            hash_tree_renewal: ConstraintLevel::Fail,
            crypto_policy: None,
        }
    }
}

/// Parsed `<eIDAS>` Trusted List constraints from EU DSS `constraint.xml`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EidasConstraints {
    /// Require Trusted Lists to carry a valid XMLDSig signature.
    pub tl_well_signed: ConstraintLevel,
    /// Maximum allowed Trusted List age since `ListIssueDateTime`.
    pub tl_freshness: Option<Duration>,
    /// Enforcement level for `tl_freshness`.
    pub tl_freshness_level: ConstraintLevel,
    /// Require Trusted List `NextUpdate` not to be expired.
    pub tl_not_expired: ConstraintLevel,
    /// Acceptable `TSLVersionIdentifier` values (e.g. `5`, `6`).
    pub tl_version: Vec<u32>,
    /// Enforcement level for `tl_version`.
    pub tl_version_level: ConstraintLevel,
    /// Acceptable TSL source locations / URIs.
    pub tl_location: MultiValueConstraint,
}

impl Default for EidasConstraints {
    fn default() -> Self {
        Self {
            tl_well_signed: ConstraintLevel::Ignore,
            tl_freshness: None,
            tl_freshness_level: ConstraintLevel::Ignore,
            tl_not_expired: ConstraintLevel::Ignore,
            tl_version: Vec::new(),
            tl_version_level: ConstraintLevel::Ignore,
            tl_location: MultiValueConstraint::ignored(),
        }
    }
}

/// Parsed `<PDFAConstraints>` section of EU DSS `constraint.xml`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfAConstraints {
    /// Acceptable ISO 19005 PDF/A profile labels (e.g. `"PDF/A-1B"`, `"PDF/A-2B"`, `"PDF/A-4"`).
    pub acceptable_profiles: MultiValueConstraint,
    /// Enforcement level requiring the PDF to pass full ISO 19005 PDF/A compliance checks.
    pub compliant: ConstraintLevel,
}

impl Default for PdfAConstraints {
    fn default() -> Self {
        Self {
            acceptable_profiles: MultiValueConstraint::ignored(),
            compliant: ConstraintLevel::Ignore,
        }
    }
}

/// Aggregated extended EU DSS `constraint.xml` sections attached to [`EtsiValidationPolicy`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExtendedPolicyConstraints {
    /// Optional `<ConstraintsParameters Name="...">` policy name.
    pub policy_name: Option<String>,
    /// Optional `<Description>` text.
    pub policy_description: Option<String>,
    /// `<ContainerConstraints>` rules.
    pub container: ContainerConstraints,
    /// `<PDFAConstraints>` rules.
    pub pdfa: PdfAConstraints,
    /// `<SignatureConstraints>` rules.
    pub signature: SignaturePolicyConstraints,
    /// `<CounterSignatureConstraints>` rules.
    pub counter_signature: CounterSignatureConstraints,
    /// `<TimestampConstraints>` rules.
    pub timestamp: TimestampConstraints,
    /// `<RevocationConstraints>` rules.
    pub revocation: RevocationConstraints,
    /// `<EvidenceRecordConstraints>` rules.
    pub evidence_record: EvidenceRecordConstraints,
    /// `<eIDAS>` Trusted List rules.
    pub eidas: EidasConstraints,
}

/// Parsed EU DSS / ETSI XML validation policy metadata and executable [`EtsiValidationPolicy`].
#[derive(Clone, Debug)]
pub struct ParsedValidationPolicy {
    /// Optional `Name` attribute on `<ConstraintsParameters>`.
    pub name: Option<String>,
    /// Optional `<Description>` text.
    pub description: Option<String>,
    /// Executable [`EtsiValidationPolicy`] derived from the XML constraints.
    pub policy: EtsiValidationPolicy,
}

/// Parse an EU DSS `constraint.xml` (ETSI TS 119 172-1 aligned) XML validation policy
/// into a [`ParsedValidationPolicy`].
///
/// Unspecified sections retain [`EtsiValidationPolicy::default`] values.
pub fn parse_validation_policy_xml(
    xml_bytes: &[u8],
) -> Result<ParsedValidationPolicy, ValidationPolicyXmlError> {
    if xml_bytes.is_empty() || xml_bytes.len() > MAX_POLICY_XML_BYTES {
        return Err(ValidationPolicyXmlError::InputTooLarge);
    }
    let text = std::str::from_utf8(xml_bytes).map_err(|_| ValidationPolicyXmlError::InvalidXml)?;
    if text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
        return Err(ValidationPolicyXmlError::InvalidXml);
    }
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
            ..Default::default()
        },
    )
    .map_err(|_| ValidationPolicyXmlError::InvalidXml)?;

    let root = doc.root_element();
    if !is_policy_element(root, "ConstraintsParameters") {
        return Err(ValidationPolicyXmlError::InvalidXml);
    }

    let name = root
        .attribute("Name")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let description = child_element(root, "Description")
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let mut policy = EtsiValidationPolicy::default();
    policy.extended.policy_name = name.clone();
    policy.extended.policy_description = description.clone();

    // 1. Global <Cryptographic> (parsed first so per-context overrides inherit global defaults)
    if let Some(crypto_node) = child_element(root, "Cryptographic") {
        if let Some(level) = parse_opt_level(crypto_node)? {
            policy.constraint_levels.crypto_constraints = level;
        }
        policy.crypto_policy = parse_crypto_section(crypto_node, policy.crypto_policy)?;
    }

    // 2. <Model Value="SHELL|CHAIN|HYBRID"/>
    if let Some(model_node) = child_element(root, "Model") {
        if let Some(raw) = model_node.attribute("Value") {
            policy.validation_model = match raw.trim().to_ascii_uppercase().as_str() {
                "SHELL" => ValidationModel::Shell,
                "CHAIN" => ValidationModel::Chain,
                "HYBRID" => ValidationModel::Hybrid,
                _ => return Err(ValidationPolicyXmlError::Unsupported),
            };
        }
    }

    // 3. <ContainerConstraints>
    if let Some(cc) = child_element(root, "ContainerConstraints") {
        policy.extended.container = parse_container_constraints(cc)?;
    }

    // 4. <SignatureConstraints>
    if let Some(sig_constraints) = child_element(root, "SignatureConstraints") {
        parse_signature_constraints(sig_constraints, &mut policy)?;
    }

    // 5. <CounterSignatureConstraints>
    if let Some(cs_node) = child_element(root, "CounterSignatureConstraints") {
        if let Some(acc_fmt) = child_element(cs_node, "AcceptableFormats") {
            policy.extended.counter_signature.acceptable_formats =
                parse_multi_value_constraint(acc_fmt)?;
        }
        if let Some(crypto_node) = child_element(cs_node, "BasicSignatureConstraints")
            .and_then(|b| child_element(b, "Cryptographic"))
            .or_else(|| child_element(cs_node, "Cryptographic"))
        {
            policy.extended.counter_signature.crypto_policy = Some(parse_crypto_section(
                crypto_node,
                policy.crypto_policy.clone(),
            )?);
        }
    }

    // 6. <TimestampConstraints>
    if let Some(ts_node) = child_element(root, "TimestampConstraints") {
        parse_timestamp_constraints(ts_node, &mut policy)?;
    }

    // 7. <RevocationConstraints>
    if let Some(rev_node) = child_element(root, "RevocationConstraints") {
        parse_revocation_constraints(rev_node, &mut policy)?;
    }

    // 8. <EvidenceRecordConstraints>
    if let Some(er_node) = child_element(root, "EvidenceRecordConstraints") {
        parse_evidence_record_constraints(er_node, &mut policy)?;
    }

    // 9. <eIDAS>
    if let Some(eidas) = child_element(root, "eIDAS") {
        parse_eidas_constraints(eidas, &mut policy)?;
    }

    // 10. <PDFAConstraints>
    if let Some(pdfa_node) = child_element(root, "PDFAConstraints") {
        if let Some(n) = child_element(pdfa_node, "AcceptablePDFAProfiles") {
            policy.extended.pdfa.acceptable_profiles = parse_multi_value_constraint(n)?;
        }
        if let Some(n) = child_element(pdfa_node, "PDFACompliant") {
            if let Some(lvl) = parse_opt_level(n)? {
                policy.extended.pdfa.compliant = lvl;
            }
        }
    }

    Ok(ParsedValidationPolicy {
        name,
        description,
        policy,
    })
}

fn parse_container_constraints(
    node: Node<'_, '_>,
) -> Result<ContainerConstraints, ValidationPolicyXmlError> {
    let mut out = ContainerConstraints::default();
    if let Some(n) = child_element(node, "AcceptableContainerTypes") {
        out.acceptable_container_types = parse_multi_value_constraint(n)?;
    }
    if let Some(n) = child_element(node, "ZipCommentPresent") {
        if let Some(lvl) = parse_opt_level(n)? {
            out.zip_comment_present = lvl;
        }
    }
    if let Some(n) = child_element(node, "AcceptableZipComment") {
        out.acceptable_zip_comment = parse_multi_value_constraint(n)?;
    }
    if let Some(n) = child_element(node, "MimeTypeFilePresent") {
        if let Some(lvl) = parse_opt_level(n)? {
            out.mime_type_file_present = lvl;
        }
    }
    if let Some(n) = child_element(node, "AcceptableMimeTypeFileContent") {
        out.acceptable_mime_type_file_content = parse_multi_value_constraint(n)?;
    }
    if let Some(n) = child_element(node, "ManifestFilePresent") {
        if let Some(lvl) = parse_opt_level(n)? {
            out.manifest_file_present = lvl;
        }
    }
    if let Some(n) = child_element(node, "SignedFilesPresent") {
        if let Some(lvl) = parse_opt_level(n)? {
            out.signed_files_present = lvl;
        }
    }
    if let Some(n) = child_element(node, "AllFilesSigned") {
        if let Some(lvl) = parse_opt_level(n)? {
            out.all_files_signed = lvl;
        }
    }
    Ok(out)
}

fn parse_signature_constraints(
    sig_constraints: Node<'_, '_>,
    policy: &mut EtsiValidationPolicy,
) -> Result<(), ValidationPolicyXmlError> {
    if let Some(sv) = child_element(sig_constraints, "StructuralValidation") {
        if let Some(lvl) = parse_opt_level(sv)? {
            policy.extended.signature.structural_validation = lvl;
        }
    }
    if let Some(acc_policies) = child_element(sig_constraints, "AcceptablePolicies") {
        let mvc = parse_multi_value_constraint(acc_policies)?;
        if let Some(level) = parse_opt_level(acc_policies)? {
            policy.constraint_levels.signature_policy = level;
        }
        let allows_any = mvc
            .values
            .iter()
            .any(|id| matches!(id.as_str(), "ANY_POLICY" | "NO_POLICY" | "*"));
        if !allows_any {
            if let Some(first) = mvc.values.first() {
                policy.expected_signature_policy = Some(first.clone());
            }
        }
        policy.extended.signature.acceptable_policies = mvc;
    }
    if let Some(n) = child_element(sig_constraints, "PolicyAvailable") {
        if let Some(lvl) = parse_opt_level(n)? {
            policy.extended.signature.policy_available = lvl;
        }
    }
    if let Some(n) = child_element(sig_constraints, "PolicyHashMatch") {
        if let Some(lvl) = parse_opt_level(n)? {
            policy.extended.signature.policy_hash_match = lvl;
        }
    }
    if let Some(n) = child_element(sig_constraints, "PolicyStore") {
        if let Some(lvl) = parse_opt_level(n)? {
            policy.extended.signature.policy_store = lvl;
        }
    }
    if let Some(n) = child_element(sig_constraints, "AcceptablePolicySpuri") {
        policy.extended.signature.acceptable_policy_spuri = parse_multi_value_constraint(n)?;
    }
    if let Some(n) = child_element(sig_constraints, "AcceptableFormats") {
        policy.extended.signature.acceptable_formats = parse_multi_value_constraint(n)?;
    }

    if let Some(basic) = child_element(sig_constraints, "BasicSignatureConstraints") {
        if let Some(crypto_node) = child_element(basic, "Cryptographic") {
            policy.extended.signature.crypto_policy = Some(parse_crypto_section(
                crypto_node,
                policy.crypto_policy.clone(),
            )?);
        }

        if let Some(signing_cert) = child_element(basic, "SigningCertificate") {
            if let Some(rev_avail) = child_element(signing_cert, "RevocationDataAvailable") {
                if let Some(level) = parse_opt_level(rev_avail)? {
                    policy.constraint_levels.revocation_missing = level;
                    policy.require_revocation_check = level != ConstraintLevel::Ignore;
                }
            }
            if let Some(rev_skip) = child_element(signing_cert, "RevocationDataSkip") {
                policy
                    .extended
                    .signature
                    .signing_certificate
                    .revocation_data_skip = parse_multi_value_constraint(rev_skip)?;
            }
            if let Some(fresh) = child_element(signing_cert, "RevocationFreshness") {
                let lvl = parse_opt_level(fresh)?;
                if let Some(lvl) = lvl {
                    policy.extended.revocation.revocation_freshness_level = lvl;
                }
                if lvl == Some(ConstraintLevel::Ignore) {
                    policy.revocation_freshness = None;
                } else if let Some(dur) = parse_time_constraint(fresh)? {
                    policy.revocation_freshness = Some(dur);
                }
            }
            if let Some(fresh_nu) = child_element(signing_cert, "RevocationFreshnessNextUpdate") {
                if let Some(lvl) = parse_opt_level(fresh_nu)? {
                    policy.revocation_freshness_next_update = lvl != ConstraintLevel::Ignore;
                    policy
                        .extended
                        .revocation
                        .revocation_freshness_next_update_level = lvl;
                }
            }

            let sc = &mut policy.extended.signature.signing_certificate;
            let mut cert_level: Option<ConstraintLevel> = None;
            for tag in ["KeyUsage", "NotExpired", "Recognition"] {
                if let Some(node) = child_element(signing_cert, tag) {
                    if let Some(lvl) = parse_opt_level(node)? {
                        cert_level = Some(match cert_level {
                            Some(prev) => stricter_level(prev, lvl),
                            None => lvl,
                        });
                    }
                }
            }
            if let Some(lvl) = cert_level {
                policy.constraint_levels.signing_cert_constraints = lvl;
            }
            if let Some(n) = child_element(signing_cert, "Recognition") {
                if let Some(lvl) = parse_opt_level(n)? {
                    sc.recognition = lvl;
                }
            }
            if let Some(n) = child_element(signing_cert, "Signature") {
                if let Some(lvl) = parse_opt_level(n)? {
                    sc.signature = lvl;
                }
            }
            if let Some(n) = child_element(signing_cert, "NotExpired") {
                if let Some(lvl) = parse_opt_level(n)? {
                    sc.not_expired = lvl;
                }
            }
            if let Some(n) = child_element(signing_cert, "KeyUsage") {
                sc.key_usage = parse_multi_value_constraint(n)?;
            }
            if let Some(n) = child_element(signing_cert, "ExtendedKeyUsage") {
                sc.extended_key_usage = parse_multi_value_constraint(n)?;
            }
            if let Some(n) = child_element(signing_cert, "PolicyIds") {
                sc.policy_ids = parse_multi_value_constraint(n)?;
            }
            if let Some(n) = child_element(signing_cert, "QCStatements") {
                if let Some(lvl) = parse_opt_level(n)? {
                    sc.qc_statements = lvl;
                }
            }
            if let Some(n) = child_element(signing_cert, "Qualification") {
                if let Some(lvl) = parse_opt_level(n)? {
                    sc.qualification = lvl;
                }
            }
            if let Some(n) = child_element(signing_cert, "SupportedByQSCD")
                .or_else(|| child_element(signing_cert, "QSCD"))
            {
                if let Some(lvl) = parse_opt_level(n)? {
                    sc.qscd = lvl;
                }
            }
            if let Some(n) = child_element(signing_cert, "IssuedToNaturalPerson") {
                if let Some(lvl) = parse_opt_level(n)? {
                    if lvl != ConstraintLevel::Ignore {
                        sc.natural_or_legal_person = MultiValueConstraint {
                            level: lvl,
                            values: vec!["NATURAL_PERSON".into()],
                        };
                    }
                }
            }
            if let Some(n) = child_element(signing_cert, "IssuedToLegalPerson") {
                if let Some(lvl) = parse_opt_level(n)? {
                    if lvl != ConstraintLevel::Ignore {
                        sc.natural_or_legal_person = MultiValueConstraint {
                            level: lvl,
                            values: vec!["LEGAL_PERSON".into()],
                        };
                    }
                }
            }
            if let Some(n) = child_element(signing_cert, "ForbiddenExtensions") {
                sc.forbidden_extensions = parse_multi_value_constraint(n)?;
            }
            if let Some(n) = child_element(signing_cert, "CommonName") {
                sc.common_name = parse_multi_value_constraint(n)?;
            }
            if let Some(n) = child_element(signing_cert, "OrganizationName") {
                sc.organization_name = parse_multi_value_constraint(n)?;
            }
            if let Some(n) = child_element(signing_cert, "OrganizationalUnit") {
                sc.organizational_unit = parse_multi_value_constraint(n)?;
            }
            if let Some(n) = child_element(signing_cert, "Country") {
                sc.country = parse_multi_value_constraint(n)?;
            }
            if let Some(n) = child_element(signing_cert, "SerialNumberPresent") {
                if let Some(lvl) = parse_opt_level(n)? {
                    sc.serial_number_present = lvl;
                }
            }
        }

        if let Some(ca_cert) = child_element(basic, "CACertificate") {
            if let Some(rev_avail) = child_element(ca_cert, "RevocationDataAvailable") {
                if let Some(level) = parse_opt_level(rev_avail)? {
                    policy.intermediate_ca_revocation_level = level;
                }
            }
            if let Some(crypto_node) = child_element(ca_cert, "Cryptographic") {
                policy.extended.signature.ca_crypto_policy = Some(parse_crypto_section(
                    crypto_node,
                    policy.crypto_policy.clone(),
                )?);
            }
            let ca = &mut policy.extended.signature.ca_certificate;
            if let Some(n) = child_element(ca_cert, "Signature") {
                if let Some(lvl) = parse_opt_level(n)? {
                    ca.signature = lvl;
                }
            }
            if let Some(n) = child_element(ca_cert, "NotExpired") {
                if let Some(lvl) = parse_opt_level(n)? {
                    ca.not_expired = lvl;
                }
            }
            if let Some(n) = child_element(ca_cert, "CA") {
                if let Some(lvl) = parse_opt_level(n)? {
                    ca.ca = lvl;
                }
            }
            if let Some(n) = child_element(ca_cert, "MaxPathLength") {
                if let Some(lvl) = parse_opt_level(n)? {
                    ca.max_path_length_level = lvl;
                }
                if let Some(val) = n.attribute("Value").or_else(|| n.text()) {
                    if let Ok(parsed) = val.trim().parse::<u32>() {
                        ca.max_path_length = Some(parsed);
                    }
                }
            }
        }
    }

    if let Some(sa) = child_element(sig_constraints, "SignedAttributes") {
        let out = &mut policy.extended.signature.signed_attributes;
        if let Some(n) = child_element(sa, "SigningCertificatePresent") {
            if let Some(lvl) = parse_opt_level(n)? {
                out.signing_certificate_present = lvl;
            }
        }
        if let Some(n) = child_element(sa, "CertDigestPresent") {
            if let Some(lvl) = parse_opt_level(n)? {
                out.cert_digest_present = lvl;
            }
        }
        if let Some(n) = child_element(sa, "CertDigestMatch") {
            if let Some(lvl) = parse_opt_level(n)? {
                out.cert_digest_match = lvl;
            }
        }
        if let Some(n) = child_element(sa, "SigningTime") {
            if let Some(lvl) = parse_opt_level(n)? {
                out.signing_time = lvl;
            }
        }
        if let Some(n) = child_element(sa, "ContentType") {
            out.content_type = parse_multi_value_constraint(n)?;
        }
        if let Some(n) = child_element(sa, "ContentHints") {
            out.content_hints = parse_multi_value_constraint(n)?;
        }
        if let Some(n) = child_element(sa, "CommitmentTypeIndication") {
            out.commitment_type_indication = parse_multi_value_constraint(n)?;
        }
        if let Some(n) = child_element(sa, "SignerLocation") {
            if let Some(lvl) = parse_opt_level(n)? {
                out.signer_location = lvl;
            }
        }
        if let Some(n) = child_element(sa, "ClaimedRoles") {
            out.claimed_roles = parse_multi_value_constraint(n)?;
        }
        if let Some(n) = child_element(sa, "CertifiedRoles") {
            out.certified_roles = parse_multi_value_constraint(n)?;
        }
    }

    if let Some(ua) = child_element(sig_constraints, "UnsignedAttributes") {
        if let Some(n) = child_element(ua, "CounterSignature") {
            if let Some(lvl) = parse_opt_level(n)? {
                policy
                    .extended
                    .signature
                    .unsigned_attributes
                    .counter_signature = lvl;
            }
        }
    }

    Ok(())
}

fn parse_timestamp_constraints(
    ts_node: Node<'_, '_>,
    policy: &mut EtsiValidationPolicy,
) -> Result<(), ValidationPolicyXmlError> {
    let tc = &mut policy.extended.timestamp;
    if let Some(n) = child_element(ts_node, "TimestampDelay") {
        if let Some(dur) = parse_time_constraint(n)? {
            tc.timestamp_delay = Some(dur);
        }
        if let Some(lvl) = parse_opt_level(n)? {
            tc.timestamp_delay_level = lvl;
        }
    }
    if let Some(n) = child_element(ts_node, "RevocationTimeAgainstBestSignatureTime") {
        if let Some(lvl) = parse_opt_level(n)? {
            tc.revocation_time_against_best_signature_time = lvl;
            policy.require_revocation_after_best_signature_time = lvl == ConstraintLevel::Fail;
        }
    }
    if let Some(n) = child_element(
        ts_node,
        "BestSignatureTimeBeforeExpirationDateOfSigningCertificate",
    ) {
        if let Some(lvl) = parse_opt_level(n)? {
            tc.best_signature_time_before_cert_expiration = lvl;
        }
    }
    if let Some(n) = child_element(ts_node, "Coherence") {
        if let Some(lvl) = parse_opt_level(n)? {
            tc.coherence = lvl;
        }
    }
    if let Some(n) = child_element(ts_node, "TSAGeneralNamePresent") {
        if let Some(lvl) = parse_opt_level(n)? {
            tc.tsa_general_name_present = lvl;
        }
    }
    if let Some(n) = child_element(ts_node, "TSAGeneralNameContentMatch") {
        if let Some(lvl) = parse_opt_level(n)? {
            tc.tsa_general_name_content_match = lvl;
        }
    }
    if let Some(n) = child_element(ts_node, "TSAGeneralNameOrderMatch") {
        if let Some(lvl) = parse_opt_level(n)? {
            tc.tsa_general_name_order_match = lvl;
        }
    }
    if let Some(n) = child_element(ts_node, "AtsHashIndex") {
        if let Some(lvl) = parse_opt_level(n)? {
            tc.ats_hash_index = lvl;
        }
    }
    if let Some(basic) = child_element(ts_node, "BasicSignatureConstraints") {
        if let Some(sc) = child_element(basic, "SigningCertificate") {
            if let Some(rev) = child_element(sc, "RevocationDataAvailable") {
                if let Some(lvl) = parse_opt_level(rev)? {
                    policy.tsa_revocation_level = lvl;
                }
            }
        }
        if let Some(crypto_node) = child_element(basic, "Cryptographic") {
            policy.extended.timestamp.crypto_policy = Some(parse_crypto_section(
                crypto_node,
                policy.crypto_policy.clone(),
            )?);
        }
    }
    Ok(())
}

fn parse_revocation_constraints(
    rev_node: Node<'_, '_>,
    policy: &mut EtsiValidationPolicy,
) -> Result<(), ValidationPolicyXmlError> {
    let rc = &mut policy.extended.revocation;
    if let Some(n) = child_element(rev_node, "UnknownStatus") {
        if let Some(lvl) = parse_opt_level(n)? {
            rc.unknown_status = lvl;
        }
    }
    if let Some(n) = child_element(rev_node, "OCSPCertHashPresent") {
        if let Some(lvl) = parse_opt_level(n)? {
            rc.ocsp_cert_hash_present = lvl;
        }
    }
    if let Some(n) = child_element(rev_node, "OCSPCertHashMatch") {
        if let Some(lvl) = parse_opt_level(n)? {
            rc.ocsp_cert_hash_match = lvl;
        }
    }
    if let Some(n) = child_element(rev_node, "SelfIssuedOCSP") {
        if let Some(lvl) = parse_opt_level(n)? {
            rc.self_issued_ocsp = lvl;
        }
    }
    if let Some(n) = child_element(rev_node, "RevocationFreshness") {
        if let Some(dur) = parse_time_constraint(n)? {
            policy.revocation_freshness = Some(dur);
        }
        if let Some(lvl) = parse_opt_level(n)? {
            rc.revocation_freshness_level = lvl;
        }
    }
    if let Some(n) = child_element(rev_node, "RevocationFreshnessNextUpdate") {
        if let Some(lvl) = parse_opt_level(n)? {
            policy.revocation_freshness_next_update = lvl != ConstraintLevel::Ignore;
            rc.revocation_freshness_next_update_level = lvl;
        }
    }
    if let Some(n) = child_element(rev_node, "RevocationSkip") {
        rc.revocation_skip = parse_multi_value_constraint(n)?;
    }
    if let Some(crypto_node) = child_element(rev_node, "BasicSignatureConstraints")
        .and_then(|b| child_element(b, "Cryptographic"))
        .or_else(|| child_element(rev_node, "Cryptographic"))
    {
        policy.extended.revocation.crypto_policy = Some(parse_crypto_section(
            crypto_node,
            policy.crypto_policy.clone(),
        )?);
    }
    Ok(())
}

fn parse_evidence_record_constraints(
    er_node: Node<'_, '_>,
    policy: &mut EtsiValidationPolicy,
) -> Result<(), ValidationPolicyXmlError> {
    let ec = &mut policy.extended.evidence_record;
    if let Some(n) = child_element(er_node, "DataObjectExistence") {
        if let Some(lvl) = parse_opt_level(n)? {
            ec.data_object_existence = lvl;
        }
    }
    if let Some(n) = child_element(er_node, "DataObjectIntact") {
        if let Some(lvl) = parse_opt_level(n)? {
            ec.data_object_intact = lvl;
        }
    }
    if let Some(n) = child_element(er_node, "DataObjectFound") {
        if let Some(lvl) = parse_opt_level(n)? {
            ec.data_object_found = lvl;
        }
    }
    if let Some(n) = child_element(er_node, "DataObjectGroup") {
        if let Some(lvl) = parse_opt_level(n)? {
            ec.data_object_group = lvl;
        }
    }
    if let Some(n) = child_element(er_node, "HashTreeRenewal") {
        if let Some(lvl) = parse_opt_level(n)? {
            ec.hash_tree_renewal = lvl;
        }
    }
    if let Some(crypto_node) = child_element(er_node, "Cryptographic") {
        policy.extended.evidence_record.crypto_policy = Some(parse_crypto_section(
            crypto_node,
            policy.crypto_policy.clone(),
        )?);
    }
    Ok(())
}

fn parse_eidas_constraints(
    eidas: Node<'_, '_>,
    policy: &mut EtsiValidationPolicy,
) -> Result<(), ValidationPolicyXmlError> {
    let ec = &mut policy.extended.eidas;
    if let Some(well_signed) = child_element(eidas, "TLWellSigned") {
        if let Some(level) = parse_opt_level(well_signed)? {
            ec.tl_well_signed = level;
            policy.require_trusted_list_signature = level == ConstraintLevel::Fail;
        }
    }
    if let Some(fresh) = child_element(eidas, "TLFreshness") {
        if let Some(dur) = parse_time_constraint(fresh)? {
            ec.tl_freshness = Some(dur);
        }
        if let Some(lvl) = parse_opt_level(fresh)? {
            ec.tl_freshness_level = lvl;
        }
    }
    if let Some(not_exp) = child_element(eidas, "TLNotExpired") {
        if let Some(lvl) = parse_opt_level(not_exp)? {
            ec.tl_not_expired = lvl;
        }
    }
    if let Some(ver) = child_element(eidas, "TLVersion") {
        if let Some(lvl) = parse_opt_level(ver)? {
            ec.tl_version_level = lvl;
        }
        let ids: Vec<u32> = ver
            .children()
            .filter(|n| is_policy_element(*n, "Id"))
            .filter_map(|n| n.text())
            .filter_map(|s| s.trim().parse::<u32>().ok())
            .collect();
        if !ids.is_empty() {
            ec.tl_version = ids;
        } else if let Some(v) = ver.attribute("Value").and_then(|s| s.trim().parse().ok()) {
            ec.tl_version = vec![v];
        }
    }
    if let Some(loc) = child_element(eidas, "TLLocation") {
        ec.tl_location = parse_multi_value_constraint(loc)?;
    }
    Ok(())
}

fn parse_crypto_section(
    crypto_node: Node<'_, '_>,
    mut crypto: CryptoValidationPolicy,
) -> Result<CryptoValidationPolicy, ValidationPolicyXmlError> {
    if let Some(enc_algos) = child_element(crypto_node, "AcceptableEncryptionAlgo") {
        let names: Vec<String> = enc_algos
            .children()
            .filter(|n| is_policy_element(*n, "Algo"))
            .filter_map(|n| n.text())
            .map(|s| s.trim().to_ascii_uppercase())
            .collect();
        if !names.is_empty() {
            crypto.allow_rsa = names.iter().any(|n| n == "RSA");
            crypto.allow_rsa_pss = names
                .iter()
                .any(|n| n == "RSASSA-PSS" || n == "RSA-PSS" || n == "RSA");
            crypto.allow_ed25519 = names.iter().any(|n| n == "EDDSA" || n == "ED25519");
            crypto.allow_ed448 = names.iter().any(|n| n == "EDDSA" || n == "ED448");
            crypto.allow_ml_dsa = names
                .iter()
                .any(|n| n == "ML-DSA" || n == "MLDSA" || n.starts_with("ML-DSA-"));
            crypto.allow_slh_dsa = names
                .iter()
                .any(|n| n == "SLH-DSA" || n == "SLHDSA" || n.starts_with("SLH-DSA-"));
            crypto.allow_ecdsa_nist = names
                .iter()
                .any(|n| n == "ECDSA" || n == "PLAIN-ECDSA" || n == "EC");
            crypto.allow_brainpool = names
                .iter()
                .any(|n| n == "ECDSA" || n == "PLAIN-ECDSA" || n == "BRAINPOOL" || n == "EC");
            if !names.iter().any(|n| n == "DSA") {
                crypto.dsa_expiration = None;
            }
        }
    }

    if let Some(min_sizes) = child_element(crypto_node, "MiniPublicKeySize") {
        for algo in min_sizes
            .children()
            .filter(|n| is_policy_element(*n, "Algo"))
        {
            let name = algo.text().unwrap_or_default().trim().to_ascii_uppercase();
            if let Some(raw_size) = algo.attribute("Size") {
                let bits = raw_size
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| ValidationPolicyXmlError::InvalidXml)?;
                match name.as_str() {
                    "RSA" | "RSASSA-PSS" | "RSA-PSS" => {
                        crypto.min_rsa_bits = crypto.min_rsa_bits.max(bits);
                    }
                    "ECDSA" | "PLAIN-ECDSA" | "EC" => {
                        crypto.min_ecdsa_bits = bits;
                    }
                    "DSA" => {
                        crypto.min_dsa_bits = bits;
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(dig_algos) = child_element(crypto_node, "AcceptableDigestAlgo") {
        let names: Vec<String> = dig_algos
            .children()
            .filter(|n| is_policy_element(*n, "Algo"))
            .filter_map(|n| n.text())
            .map(|s| s.trim().to_ascii_uppercase())
            .collect();
        if !names.is_empty() {
            let all_known = [
                (DigestAlgorithm::Sha1, &["SHA1", "SHA-1"][..]),
                (DigestAlgorithm::Sha224, &["SHA224", "SHA-224"][..]),
                (DigestAlgorithm::Sha256, &["SHA256", "SHA-256"][..]),
                (DigestAlgorithm::Sha384, &["SHA384", "SHA-384"][..]),
                (DigestAlgorithm::Sha512, &["SHA512", "SHA-512"][..]),
                (DigestAlgorithm::Sha3_224, &["SHA3-224", "SHA3_224"][..]),
                (DigestAlgorithm::Sha3_256, &["SHA3-256", "SHA3_256"][..]),
                (DigestAlgorithm::Sha3_384, &["SHA3-384", "SHA3_384"][..]),
                (DigestAlgorithm::Sha3_512, &["SHA3-512", "SHA3_512"][..]),
                (DigestAlgorithm::Ripemd160, &["RIPEMD160", "RIPEMD-160"][..]),
            ];
            let mut disallowed = Vec::new();
            for (alg, aliases) in all_known {
                if !names.iter().any(|n| aliases.contains(&n.as_str())) {
                    disallowed.push(alg);
                }
            }
            crypto.disallowed_digests = disallowed;
        }
    }

    if let Some(exp_node) = child_element(crypto_node, "AlgoExpirationDate") {
        let _format = exp_node.attribute("Format");
        let _update_date = exp_node.attribute("UpdateDate");
        let mut rsa_tiers: Vec<(u32, Option<SystemTime>)> = Vec::new();
        for algo in exp_node
            .children()
            .filter(|n| is_policy_element(*n, "Algo"))
        {
            let name = algo.text().unwrap_or_default().trim().to_ascii_uppercase();
            let date = match algo.attribute("Date") {
                Some(raw) => Some(parse_policy_date(raw)?),
                None => None,
            };
            let size: Option<u32> = match algo.attribute("Size") {
                Some(raw) => Some(
                    raw.trim()
                        .parse::<u32>()
                        .map_err(|_| ValidationPolicyXmlError::InvalidXml)?,
                ),
                None => None,
            };

            match name.as_str() {
                "SHA1" | "SHA-1" => {
                    if let Some(d) = date {
                        crypto.sha1_expiration = Some(d);
                    }
                }
                "RIPEMD160" | "RIPEMD-160" => {
                    if let Some(d) = date {
                        crypto.ripemd160_expiration = Some(d);
                    }
                }
                "SHA224" | "SHA-224" => {
                    if let Some(d) = date {
                        crypto = crypto.with_digest_expiration(DigestAlgorithm::Sha224, d);
                    }
                }
                "SHA256" | "SHA-256" => {
                    if let Some(d) = date {
                        crypto = crypto.with_digest_expiration(DigestAlgorithm::Sha256, d);
                    }
                }
                "SHA384" | "SHA-384" => {
                    if let Some(d) = date {
                        crypto = crypto.with_digest_expiration(DigestAlgorithm::Sha384, d);
                    }
                }
                "SHA512" | "SHA-512" => {
                    if let Some(d) = date {
                        crypto = crypto.with_digest_expiration(DigestAlgorithm::Sha512, d);
                    }
                }
                "SHA3-224" | "SHA3_224" => {
                    if let Some(d) = date {
                        crypto = crypto.with_digest_expiration(DigestAlgorithm::Sha3_224, d);
                    }
                }
                "SHA3-256" | "SHA3_256" => {
                    if let Some(d) = date {
                        crypto = crypto.with_digest_expiration(DigestAlgorithm::Sha3_256, d);
                    }
                }
                "SHA3-384" | "SHA3_384" => {
                    if let Some(d) = date {
                        crypto = crypto.with_digest_expiration(DigestAlgorithm::Sha3_384, d);
                    }
                }
                "SHA3-512" | "SHA3_512" => {
                    if let Some(d) = date {
                        crypto = crypto.with_digest_expiration(DigestAlgorithm::Sha3_512, d);
                    }
                }
                "DSA" => {
                    if let Some(d) = date {
                        crypto.dsa_expiration = Some(d);
                    }
                }
                "RSA" | "RSASSA-PSS" | "RSA-PSS" => {
                    if let Some(bits) = size {
                        if let Some(existing) = rsa_tiers.iter_mut().find(|(s, _)| *s == bits) {
                            if let (Some(prev), Some(curr)) = (existing.1, date) {
                                if curr < prev {
                                    existing.1 = Some(curr);
                                }
                            } else if existing.1.is_none() {
                                existing.1 = date;
                            }
                        } else {
                            rsa_tiers.push((bits, date));
                        }
                    }
                }
                _ => {}
            }
        }

        if !rsa_tiers.is_empty() {
            rsa_tiers.sort_by_key(|(bits, _)| *bits);
            let mut rules = Vec::new();
            for idx in 0..rsa_tiers.len() {
                let (bits, maybe_date) = rsa_tiers[idx];
                if let Some(effective_from) = maybe_date {
                    let next_min_bits = rsa_tiers
                        .get(idx + 1)
                        .map(|(next_bits, _)| *next_bits)
                        .unwrap_or_else(|| bits.saturating_add(1));
                    rules.push(RsaKeySizeRule {
                        min_bits: next_min_bits,
                        effective_from,
                    });
                }
            }
            if !rules.is_empty() {
                crypto.rsa_key_size_rules = rules;
            }
        }
    }

    Ok(crypto)
}

fn parse_multi_value_constraint(
    node: Node<'_, '_>,
) -> Result<MultiValueConstraint, ValidationPolicyXmlError> {
    let level = parse_opt_level(node)?.unwrap_or(ConstraintLevel::Fail);
    let values = node
        .children()
        .filter(|n| is_policy_element(*n, "Id"))
        .filter_map(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    Ok(MultiValueConstraint { level, values })
}

fn parse_time_constraint(node: Node<'_, '_>) -> Result<Option<Duration>, ValidationPolicyXmlError> {
    let Some(raw_val) = node.attribute("Value") else {
        return Ok(None);
    };
    let val = raw_val
        .trim()
        .parse::<u64>()
        .map_err(|_| ValidationPolicyXmlError::InvalidXml)?;
    let unit = node
        .attribute("Unit")
        .map(|u| u.trim().to_ascii_uppercase())
        .unwrap_or_else(|| "SECONDS".to_owned());
    let secs = match unit.as_str() {
        "MILLISECONDS" => val / 1000,
        "SECONDS" => val,
        "MINUTES" => val.saturating_mul(60),
        "HOURS" => val.saturating_mul(3600),
        "DAYS" => val.saturating_mul(86_400),
        _ => return Err(ValidationPolicyXmlError::Unsupported),
    };
    Ok(Some(Duration::from_secs(secs)))
}

fn parse_policy_date(raw: &str) -> Result<SystemTime, ValidationPolicyXmlError> {
    let trimmed = raw.trim();
    if trimmed.len() == 10 && trimmed.as_bytes()[4] == b'-' && trimmed.as_bytes()[7] == b'-' {
        let iso = format!("{trimmed}T00:00:00Z");
        parse_iso8601_time(&iso).ok_or(ValidationPolicyXmlError::InvalidXml)
    } else if trimmed.len() == 7 && trimmed.as_bytes()[4] == b'-' {
        let iso = format!("{trimmed}-01T00:00:00Z");
        parse_iso8601_time(&iso).ok_or(ValidationPolicyXmlError::InvalidXml)
    } else if trimmed.len() == 4 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let iso = format!("{trimmed}-01-01T00:00:00Z");
        parse_iso8601_time(&iso).ok_or(ValidationPolicyXmlError::InvalidXml)
    } else {
        parse_iso8601_time(trimmed).ok_or(ValidationPolicyXmlError::InvalidXml)
    }
}

fn parse_opt_level(
    node: Node<'_, '_>,
) -> Result<Option<ConstraintLevel>, ValidationPolicyXmlError> {
    let Some(raw) = node.attribute("Level") else {
        return Ok(None);
    };
    let level = match raw.trim().to_ascii_uppercase().as_str() {
        "FAIL" => ConstraintLevel::Fail,
        "WARN" => ConstraintLevel::Warn,
        "INFORM" => ConstraintLevel::Inform,
        "IGNORE" => ConstraintLevel::Ignore,
        _ => return Err(ValidationPolicyXmlError::Unsupported),
    };
    Ok(Some(level))
}

fn stricter_level(a: ConstraintLevel, b: ConstraintLevel) -> ConstraintLevel {
    fn rank(level: ConstraintLevel) -> u8 {
        match level {
            ConstraintLevel::Ignore => 0,
            ConstraintLevel::Inform => 1,
            ConstraintLevel::Warn => 2,
            ConstraintLevel::Fail => 3,
        }
    }
    if rank(a) >= rank(b) {
        a
    } else {
        b
    }
}

fn child_element<'a, 'i>(parent: Node<'a, 'i>, local_name: &str) -> Option<Node<'a, 'i>> {
    parent
        .children()
        .find(|n| is_policy_element(*n, local_name))
}

fn is_policy_element(node: Node<'_, '_>, local_name: &str) -> bool {
    node.is_element()
        && node.tag_name().name() == local_name
        && matches!(node.tag_name().namespace(), None | Some(DSS_POLICY_NS))
}
