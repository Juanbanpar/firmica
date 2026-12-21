//! Unified **RFC 4998 ASN.1** (`ERS`) and **RFC 6283 XML** (`XMLERS`) Evidence Records.
//!
//! Evidence Records provide long-term, format-independent proof of existence and
//! integrity for one or more archived data objects via reduced Merkle hash trees
//! and renewable RFC 3161 archive timestamps:
//! - **RFC 4998 ASN.1 ERS**: DER-encoded `EvidenceRecord` (`feature = "cades"`).
//! - **RFC 6283 XMLERS**: XML `EvidenceRecord` in `urn:ietf:params:xml:ns:ers`
//!   (`all(feature = "cades", feature = "xades")`).
//!
//! All creation and renewal functions are sans-IO: callers supply a closure
//! receiving a DER-encoded RFC 3161 `TimeStampReq` (over the Merkle root digest,
//! never raw document bytes) and returning a DER-encoded RFC 3161 `TimeStampResp`.

use firmica_signing::verification::{Integrity, TimestampCheck};
#[cfg(feature = "cades")]
use firmica_signing::DigestAlgorithm;

/// Wire format of an Evidence Record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceRecordFormat {
    /// RFC 4998 DER-encoded ASN.1 Evidence Record (`ERS`).
    Asn1Ers,
    /// RFC 6283 XML Evidence Record (`XMLERS`, `urn:ietf:params:xml:ns:ers`).
    XmlErs,
}

/// Offline cryptographic verification result of an Evidence Record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceRecordVerification {
    /// Detected wire format (`Asn1Ers` or `XmlErs`).
    pub format: EvidenceRecordFormat,
    /// Overall integrity of the Merkle hash trees, renewal chain, and RFC 3161 timestamps.
    pub status: Integrity,
    /// Number of `ArchiveTimeStampChain` entries verified.
    pub chain_count: usize,
    /// Chronological RFC 3161 `TimeStampToken` verification results.
    pub timestamps: Vec<TimestampCheck>,
}

/// Failure to create, renew, or parse an Evidence Record.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ErsError {
    /// The supplied data objects, nonce, or TSA response were rejected.
    #[error("invalid evidence record input or TSA response")]
    InvalidInput,
    /// Evidence record or data exceeds a safety limit.
    #[error("evidence record exceeds a resource limit")]
    InputTooLarge,
    /// Malformed or unsupported Evidence Record syntax.
    #[error("malformed or unsupported evidence record")]
    Unsupported,
    /// The required Cargo feature (`cades` or `xades`) is disabled.
    #[error("evidence record format is disabled by Cargo features")]
    FeatureDisabled,
    /// The caller's TSA transport closure returned an error.
    #[error("TSA exchange failed")]
    TsaExchange,
}

/// Create a DER-encoded **RFC 4998 ASN.1** `EvidenceRecord` covering `data_objects`.
#[cfg(feature = "cades")]
pub fn create_asn1_evidence_record<F, E>(
    data_objects: &[&[u8]],
    digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ErsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    firmica_cades::ers::create_evidence_record(data_objects, digest_alg, nonce, exchange_tsa)
        .map_err(map_cades_err)
}

/// Perform **RFC 4998 §5.2 simple timestamp renewal** on a DER ASN.1 `EvidenceRecord`.
#[cfg(feature = "cades")]
pub fn renew_asn1_evidence_record_timestamp<F, E>(
    ers_der: &[u8],
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ErsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    firmica_cades::ers::renew_evidence_record_timestamp(ers_der, nonce, exchange_tsa)
        .map_err(map_cades_err)
}

/// Perform **RFC 4998 §5.3 hash-tree renewal** on a DER ASN.1 `EvidenceRecord`,
/// starting a new `ArchiveTimeStampChain` with `new_digest_alg`.
#[cfg(feature = "cades")]
pub fn renew_asn1_evidence_record_hash_tree<F, E>(
    ers_der: &[u8],
    data_objects: &[&[u8]],
    new_digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ErsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    firmica_cades::ers::renew_evidence_record_hash_tree(
        ers_der,
        data_objects,
        new_digest_alg,
        nonce,
        exchange_tsa,
    )
    .map_err(map_cades_err)
}

/// Create an **RFC 6283 XML** `EvidenceRecord` (`XMLERS`) covering `data_objects`.
#[cfg(all(feature = "cades", feature = "xades"))]
pub fn create_xml_evidence_record<F, E>(
    data_objects: &[&[u8]],
    digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ErsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let root = firmica_xades::ers::xml_evidence_record_root_digest(data_objects, digest_alg)
        .map_err(map_xades_err)?;
    let tsq = firmica_cades::build_timestamp_request_digest(digest_alg, &root, nonce)
        .map_err(map_cades_err)?;
    let tsr = exchange_tsa(&tsq).map_err(|_| ErsError::TsaExchange)?;
    let tst_der =
        firmica_cades::extract_verified_timestamp_token_digest(&tsr, digest_alg, &root, nonce)
            .map_err(map_cades_err)?;
    firmica_xades::ers::build_xml_evidence_record_with_token(data_objects, digest_alg, &tst_der)
        .map_err(map_xades_err)
}

/// Perform **RFC 6283 §4.2 simple timestamp renewal** on an XML Evidence Record.
#[cfg(all(feature = "cades", feature = "xades"))]
pub fn renew_xml_evidence_record_timestamp<F, E>(
    xml_ers: &[u8],
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ErsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let (digest_alg, digest) =
        firmica_xades::ers::xml_evidence_record_renewal_digest(xml_ers).map_err(map_xades_err)?;
    let tsq = firmica_cades::build_timestamp_request_digest(digest_alg, &digest, nonce)
        .map_err(map_cades_err)?;
    let tsr = exchange_tsa(&tsq).map_err(|_| ErsError::TsaExchange)?;
    let tst_der =
        firmica_cades::extract_verified_timestamp_token_digest(&tsr, digest_alg, &digest, nonce)
            .map_err(map_cades_err)?;
    firmica_xades::ers::renew_xml_evidence_record_timestamp(xml_ers, &tst_der)
        .map_err(map_xades_err)
}

/// Perform **RFC 6283 §4.3 hash-tree renewal** on an XML Evidence Record,
/// starting a new `<ArchiveTimeStampChain>` with `new_digest_alg`.
#[cfg(all(feature = "cades", feature = "xades"))]
pub fn renew_xml_evidence_record_hash_tree<F, E>(
    xml_ers: &[u8],
    data_objects: &[&[u8]],
    new_digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ErsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let root = firmica_xades::ers::xml_evidence_record_hash_tree_renewal_digest(
        xml_ers,
        data_objects,
        new_digest_alg,
    )
    .map_err(map_xades_err)?;
    let tsq = firmica_cades::build_timestamp_request_digest(new_digest_alg, &root, nonce)
        .map_err(map_cades_err)?;
    let tsr = exchange_tsa(&tsq).map_err(|_| ErsError::TsaExchange)?;
    let tst_der =
        firmica_cades::extract_verified_timestamp_token_digest(&tsr, new_digest_alg, &root, nonce)
            .map_err(map_cades_err)?;
    firmica_xades::ers::renew_xml_evidence_record_hash_tree(
        xml_ers,
        data_objects,
        new_digest_alg,
        &tst_der,
    )
    .map_err(map_xades_err)
}

/// Auto-detect and offline-verify an RFC 4998 ASN.1 `ERS` or RFC 6283 `XMLERS`
/// evidence record against `data_objects`.
///
/// Checks the reduced Merkle hash tree(s), renewal chaining digests across
/// timestamps and chains, and the cryptographic signature + `MessageImprint` of
/// every embedded RFC 3161 `TimeStampToken`. Does not validate TSA certificate
/// trust chains or revocation.
pub fn verify_evidence_record(
    evidence_record: &[u8],
    data_objects: &[&[u8]],
) -> Result<EvidenceRecordVerification, ErsError> {
    let trimmed = evidence_record
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &evidence_record[i..])
        .unwrap_or(&[]);
    if trimmed.is_empty() {
        return Err(ErsError::Unsupported);
    }

    if trimmed[0] == b'<' {
        verify_xml_ers(evidence_record, data_objects)
    } else if evidence_record[0] == 0x30 {
        verify_asn1_ers(evidence_record, data_objects)
    } else {
        Err(ErsError::Unsupported)
    }
}

/// Embed an RFC 4998 ASN.1 or RFC 6283 XML Evidence Record directly inside a signed
/// **CAdES** (`id-aa-er-internal`), **XAdES** (`<xadesen:SealingEvidenceRecords>`), or
/// **ASiC-E** (`META-INF/ASiCEvidenceRecordManifest001.xml` + `META-INF/evidencerecord001.{ers|xml}`)
/// document.
///
/// CAdES supports `EvidenceRecordFormat::Asn1Ers` per RFC 4998 §6.2 / ETSI EN 319 122-3;
/// XAdES and ASiC-E support both `Asn1Ers` and `XmlErs`.
#[cfg(feature = "cades")]
pub fn embed_evidence_record<F, E>(
    signed_document: &[u8],
    detached_content: Option<&[u8]>,
    format: EvidenceRecordFormat,
    digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ErsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let trimmed = signed_document
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &signed_document[i..])
        .unwrap_or(&[]);
    if trimmed.is_empty() {
        return Err(ErsError::Unsupported);
    }

    if signed_document.starts_with(b"PK\x03\x04") {
        embed_asic_er(signed_document, format, digest_alg, nonce, exchange_tsa)
    } else if trimmed[0] == b'<' {
        embed_xades_er(signed_document, format, digest_alg, nonce, exchange_tsa)
    } else if trimmed[0] == b'{' {
        embed_jades_er(signed_document, format, digest_alg, nonce, exchange_tsa)
    } else if signed_document[0] == 0x30 {
        if format != EvidenceRecordFormat::Asn1Ers {
            return Err(ErsError::Unsupported);
        }
        firmica_cades::ers::add_embedded_evidence_record(
            signed_document,
            detached_content,
            digest_alg,
            nonce,
            exchange_tsa,
        )
        .map_err(map_cades_err)
    } else {
        Err(ErsError::Unsupported)
    }
}

/// Auto-detect and offline-verify all Evidence Records embedded inside a signed
/// **CAdES**, **XAdES**, or **ASiC** document.
pub fn verify_embedded_evidence_records(
    signed_document: &[u8],
    detached_content: Option<&[u8]>,
) -> Result<Vec<EvidenceRecordVerification>, ErsError> {
    let trimmed = signed_document
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &signed_document[i..])
        .unwrap_or(&[]);
    if trimmed.is_empty() {
        return Err(ErsError::Unsupported);
    }

    if signed_document.starts_with(b"PK\x03\x04") {
        verify_embedded_asic_ers(signed_document)
    } else if trimmed[0] == b'<' {
        verify_embedded_xades_ers(signed_document)
    } else if trimmed[0] == b'{' {
        verify_embedded_jades_ers(signed_document)
    } else if signed_document[0] == 0x30 {
        verify_embedded_cades_ers(signed_document, detached_content)
    } else {
        Err(ErsError::Unsupported)
    }
}

#[cfg(all(feature = "cades", feature = "asic"))]
fn embed_asic_er<F, E>(
    container_bytes: &[u8],
    format: EvidenceRecordFormat,
    digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ErsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let kind = match format {
        EvidenceRecordFormat::Asn1Ers => firmica_asic::ers::AsicEvidenceRecordKind::Asn1Ers,
        EvidenceRecordFormat::XmlErs => firmica_asic::ers::AsicEvidenceRecordKind::XmlErs,
    };
    firmica_asic::ers::add_evidence_record(container_bytes, kind, digest_alg, nonce, exchange_tsa)
        .map_err(|_| ErsError::InvalidInput)
}

#[cfg(all(feature = "cades", not(feature = "asic")))]
fn embed_asic_er<F, E>(
    _container_bytes: &[u8],
    _format: EvidenceRecordFormat,
    _digest_alg: DigestAlgorithm,
    _nonce: u64,
    _exchange_tsa: F,
) -> Result<Vec<u8>, ErsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    Err(ErsError::FeatureDisabled)
}

#[cfg(all(feature = "cades", feature = "xades"))]
fn embed_xades_er<F, E>(
    signed_xml: &[u8],
    format: EvidenceRecordFormat,
    digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ErsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let group_digest =
        firmica_xades::ers::xades_sealing_evidence_record_digest(signed_xml, digest_alg)
            .map_err(map_xades_err)?;
    match format {
        EvidenceRecordFormat::XmlErs => {
            let tsq =
                firmica_cades::build_timestamp_request_digest(digest_alg, &group_digest, nonce)
                    .map_err(map_cades_err)?;
            let tsr = exchange_tsa(&tsq).map_err(|_| ErsError::TsaExchange)?;
            let tst_der = firmica_cades::extract_verified_timestamp_token_digest(
                &tsr,
                digest_alg,
                &group_digest,
                nonce,
            )
            .map_err(map_cades_err)?;
            let xml_er = firmica_xades::ers::build_xml_evidence_record_from_digests_with_token(
                &[group_digest],
                digest_alg,
                &tst_der,
            )
            .map_err(map_xades_err)?;
            firmica_xades::ers::embed_xml_evidence_record(signed_xml, &xml_er)
                .map_err(map_xades_err)
        }
        EvidenceRecordFormat::Asn1Ers => {
            let er_der = firmica_cades::ers::create_evidence_record_from_digests(
                &[group_digest],
                digest_alg,
                nonce,
                exchange_tsa,
            )
            .map_err(map_cades_err)?;
            firmica_xades::ers::embed_asn1_evidence_record(signed_xml, &er_der)
                .map_err(map_xades_err)
        }
    }
}

#[cfg(all(feature = "cades", not(feature = "xades")))]
fn embed_xades_er<F, E>(
    _signed_xml: &[u8],
    _format: EvidenceRecordFormat,
    _digest_alg: DigestAlgorithm,
    _nonce: u64,
    _exchange_tsa: F,
) -> Result<Vec<u8>, ErsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    Err(ErsError::FeatureDisabled)
}

#[cfg(feature = "cades")]
fn verify_embedded_cades_ers(
    cades_der: &[u8],
    detached_content: Option<&[u8]>,
) -> Result<Vec<EvidenceRecordVerification>, ErsError> {
    let checks = firmica_cades::ers::verify_embedded_evidence_records(cades_der, detached_content)
        .map_err(|_| ErsError::Unsupported)?;
    Ok(checks
        .into_iter()
        .map(|check| EvidenceRecordVerification {
            format: EvidenceRecordFormat::Asn1Ers,
            status: check.status,
            chain_count: check.chain_count,
            timestamps: check.timestamps,
        })
        .collect())
}

#[cfg(not(feature = "cades"))]
fn verify_embedded_cades_ers(
    _cades_der: &[u8],
    _detached_content: Option<&[u8]>,
) -> Result<Vec<EvidenceRecordVerification>, ErsError> {
    Err(ErsError::FeatureDisabled)
}

#[cfg(all(feature = "cades", feature = "xades"))]
fn verify_embedded_xades_ers(
    signed_xml: &[u8],
) -> Result<Vec<EvidenceRecordVerification>, ErsError> {
    let extracted = match firmica_xades::ers::extract_embedded_evidence_records(signed_xml) {
        Ok(items) => items,
        Err(firmica_xades::ers::XmlErsError::DigestMismatch) => {
            return Ok(vec![EvidenceRecordVerification {
                format: EvidenceRecordFormat::XmlErs,
                status: Integrity::Invalid,
                chain_count: 0,
                timestamps: Vec::new(),
            }]);
        }
        Err(_) => return Err(ErsError::Unsupported),
    };
    let mut results = Vec::with_capacity(extracted.len());
    for item in extracted {
        match item {
            firmica_xades::ers::EmbeddedXadesEvidenceRecord::Xml(xml_er) => {
                let mut timestamps = Vec::with_capacity(xml_er.timestamps.len());
                let mut all_valid = !xml_er.timestamps.is_empty();
                for target in &xml_er.timestamps {
                    let ts = firmica_cades::verify_timestamp_token_digest(
                        &target.token_der,
                        target.digest_algorithm,
                        &target.expected_digest,
                    );
                    if ts.status != Integrity::Valid {
                        all_valid = false;
                    }
                    timestamps.push(ts);
                }
                results.push(EvidenceRecordVerification {
                    format: EvidenceRecordFormat::XmlErs,
                    status: if all_valid {
                        Integrity::Valid
                    } else {
                        Integrity::Invalid
                    },
                    chain_count: xml_er.chain_count,
                    timestamps,
                });
            }
            firmica_xades::ers::EmbeddedXadesEvidenceRecord::Asn1 {
                er_der,
                signature_components,
            } => {
                // Compute ETSI TS 119 132-3 digest group per chain digest algorithm so
                // multi-chain RFC 4998 §5.3 hash-tree renewals validate cleanly.
                let check =
                    firmica_cades::ers::verify_evidence_record_with_digest_fn(&er_der, |alg| {
                        vec![firmica_xades::ers::compute_xades_digest_group(
                            &signature_components,
                            alg,
                        )]
                    })
                    .map_err(|_| ErsError::Unsupported)?;
                results.push(EvidenceRecordVerification {
                    format: EvidenceRecordFormat::Asn1Ers,
                    status: check.status,
                    chain_count: check.chain_count,
                    timestamps: check.timestamps,
                });
            }
        }
    }
    Ok(results)
}

#[cfg(not(all(feature = "cades", feature = "xades")))]
fn verify_embedded_xades_ers(
    _signed_xml: &[u8],
) -> Result<Vec<EvidenceRecordVerification>, ErsError> {
    Err(ErsError::FeatureDisabled)
}

#[cfg(feature = "asic")]
fn verify_embedded_asic_ers(
    container_bytes: &[u8],
) -> Result<Vec<EvidenceRecordVerification>, ErsError> {
    let checks = firmica_asic::ers::verify_evidence_records(container_bytes)
        .map_err(|_| ErsError::Unsupported)?;
    Ok(checks
        .into_iter()
        .map(|check| EvidenceRecordVerification {
            format: match check.kind {
                firmica_asic::ers::AsicEvidenceRecordKind::Asn1Ers => EvidenceRecordFormat::Asn1Ers,
                firmica_asic::ers::AsicEvidenceRecordKind::XmlErs => EvidenceRecordFormat::XmlErs,
            },
            status: check.status,
            chain_count: check.chain_count,
            timestamps: check.timestamps,
        })
        .collect())
}

#[cfg(not(feature = "asic"))]
fn verify_embedded_asic_ers(
    _container_bytes: &[u8],
) -> Result<Vec<EvidenceRecordVerification>, ErsError> {
    Err(ErsError::FeatureDisabled)
}

#[cfg(all(feature = "cades", feature = "jades"))]
fn embed_jades_er<F, E>(
    jades_json: &[u8],
    format: EvidenceRecordFormat,
    digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ErsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let group_digest =
        firmica_jades::ers::jades_sealing_evidence_record_digest(jades_json, None, digest_alg)
            .map_err(|_| ErsError::InvalidInput)?;
    match format {
        EvidenceRecordFormat::Asn1Ers => {
            let er_der = firmica_cades::ers::create_evidence_record_from_digests(
                &[group_digest],
                digest_alg,
                nonce,
                exchange_tsa,
            )
            .map_err(map_cades_err)?;
            firmica_jades::ers::embed_asn1_evidence_record(jades_json, None, &er_der)
                .map_err(|_| ErsError::InvalidInput)
        }
        EvidenceRecordFormat::XmlErs => {
            #[cfg(feature = "xades")]
            {
                let tsq =
                    firmica_cades::build_timestamp_request_digest(digest_alg, &group_digest, nonce)
                        .map_err(map_cades_err)?;
                let tsr = exchange_tsa(&tsq).map_err(|_| ErsError::TsaExchange)?;
                let tst_der = firmica_cades::extract_verified_timestamp_token_digest(
                    &tsr,
                    digest_alg,
                    &group_digest,
                    nonce,
                )
                .map_err(map_cades_err)?;
                let xml_er = firmica_xades::ers::build_xml_evidence_record_from_digests_with_token(
                    &[group_digest],
                    digest_alg,
                    &tst_der,
                )
                .map_err(map_xades_err)?;
                firmica_jades::ers::embed_xml_evidence_record(jades_json, None, &xml_er)
                    .map_err(|_| ErsError::InvalidInput)
            }
            #[cfg(not(feature = "xades"))]
            {
                let _ = (nonce, exchange_tsa);
                Err(ErsError::FeatureDisabled)
            }
        }
    }
}

#[cfg(all(feature = "cades", not(feature = "jades")))]
fn embed_jades_er<F, E>(
    _jades_json: &[u8],
    _format: EvidenceRecordFormat,
    _digest_alg: DigestAlgorithm,
    _nonce: u64,
    _exchange_tsa: F,
) -> Result<Vec<u8>, ErsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    Err(ErsError::FeatureDisabled)
}

#[cfg(all(feature = "cades", feature = "jades"))]
fn verify_embedded_jades_ers(
    jades_json: &[u8],
) -> Result<Vec<EvidenceRecordVerification>, ErsError> {
    let extracted = firmica_jades::ers::extract_embedded_evidence_records(jades_json)
        .map_err(|_| ErsError::Unsupported)?;
    let mut results = Vec::with_capacity(extracted.len());
    for item in extracted {
        match item {
            firmica_jades::ers::EmbeddedJadesEvidenceRecord::Asn1 { check, .. } => {
                results.push(EvidenceRecordVerification {
                    format: EvidenceRecordFormat::Asn1Ers,
                    status: check.status,
                    chain_count: check.chain_count,
                    timestamps: check.timestamps,
                });
            }
            firmica_jades::ers::EmbeddedJadesEvidenceRecord::Xml {
                er_xml,
                signature_components,
                ..
            } => {
                #[cfg(feature = "xades")]
                {
                    let xml_er = firmica_xades::ers::extract_xml_evidence_record_with_digests(
                        &er_xml,
                        |alg| {
                            vec![firmica_jades::ers::compute_jades_digest_group(
                                &signature_components,
                                alg,
                            )]
                        },
                    );
                    match xml_er {
                        Ok(er) => {
                            let mut timestamps = Vec::with_capacity(er.timestamps.len());
                            let mut all_valid = !er.timestamps.is_empty();
                            for target in &er.timestamps {
                                let ts = firmica_cades::verify_timestamp_token_digest(
                                    &target.token_der,
                                    target.digest_algorithm,
                                    &target.expected_digest,
                                );
                                if ts.status != Integrity::Valid {
                                    all_valid = false;
                                }
                                timestamps.push(ts);
                            }
                            results.push(EvidenceRecordVerification {
                                format: EvidenceRecordFormat::XmlErs,
                                status: if all_valid {
                                    Integrity::Valid
                                } else {
                                    Integrity::Invalid
                                },
                                chain_count: er.chain_count,
                                timestamps,
                            });
                        }
                        Err(firmica_xades::ers::XmlErsError::DigestMismatch) => {
                            results.push(EvidenceRecordVerification {
                                format: EvidenceRecordFormat::XmlErs,
                                status: Integrity::Invalid,
                                chain_count: 0,
                                timestamps: Vec::new(),
                            });
                        }
                        Err(_) => return Err(ErsError::Unsupported),
                    }
                }
                #[cfg(not(feature = "xades"))]
                {
                    let _ = (er_xml, signature_components);
                    return Err(ErsError::FeatureDisabled);
                }
            }
        }
    }
    Ok(results)
}

#[cfg(not(all(feature = "cades", feature = "jades")))]
fn verify_embedded_jades_ers(
    _jades_json: &[u8],
) -> Result<Vec<EvidenceRecordVerification>, ErsError> {
    Err(ErsError::FeatureDisabled)
}

#[cfg(feature = "cades")]
fn verify_asn1_ers(
    ers_der: &[u8],
    data_objects: &[&[u8]],
) -> Result<EvidenceRecordVerification, ErsError> {
    let check = firmica_cades::ers::verify_evidence_record(ers_der, data_objects)
        .map_err(|_| ErsError::Unsupported)?;
    Ok(EvidenceRecordVerification {
        format: EvidenceRecordFormat::Asn1Ers,
        status: check.status,
        chain_count: check.chain_count,
        timestamps: check.timestamps,
    })
}

#[cfg(not(feature = "cades"))]
fn verify_asn1_ers(
    _ers_der: &[u8],
    _data_objects: &[&[u8]],
) -> Result<EvidenceRecordVerification, ErsError> {
    Err(ErsError::FeatureDisabled)
}

#[cfg(all(feature = "cades", feature = "xades"))]
fn verify_xml_ers(
    xml_ers: &[u8],
    data_objects: &[&[u8]],
) -> Result<EvidenceRecordVerification, ErsError> {
    match firmica_xades::ers::extract_xml_evidence_record(xml_ers, data_objects) {
        Ok(extracted) => {
            let mut timestamps = Vec::with_capacity(extracted.timestamps.len());
            let mut all_valid = !extracted.timestamps.is_empty();
            for target in &extracted.timestamps {
                let ts_check = firmica_cades::verify_timestamp_token_digest(
                    &target.token_der,
                    target.digest_algorithm,
                    &target.expected_digest,
                );
                if ts_check.status != Integrity::Valid {
                    all_valid = false;
                }
                timestamps.push(ts_check);
            }
            Ok(EvidenceRecordVerification {
                format: EvidenceRecordFormat::XmlErs,
                status: if all_valid {
                    Integrity::Valid
                } else {
                    Integrity::Invalid
                },
                chain_count: extracted.chain_count,
                timestamps,
            })
        }
        Err(firmica_xades::ers::XmlErsError::DigestMismatch) => Ok(EvidenceRecordVerification {
            format: EvidenceRecordFormat::XmlErs,
            status: Integrity::Invalid,
            chain_count: 0,
            timestamps: Vec::new(),
        }),
        Err(firmica_xades::ers::XmlErsError::Invalid)
        | Err(firmica_xades::ers::XmlErsError::Unsupported) => Err(ErsError::Unsupported),
    }
}

#[cfg(not(all(feature = "cades", feature = "xades")))]
fn verify_xml_ers(
    _xml_ers: &[u8],
    _data_objects: &[&[u8]],
) -> Result<EvidenceRecordVerification, ErsError> {
    Err(ErsError::FeatureDisabled)
}

#[cfg(feature = "cades")]
fn map_cades_err(err: firmica_cades::CadesError) -> ErsError {
    match err {
        firmica_cades::CadesError::InputTooLarge => ErsError::InputTooLarge,
        _ => ErsError::InvalidInput,
    }
}

#[cfg(all(feature = "cades", feature = "xades"))]
fn map_xades_err(err: firmica_xades::XadesError) -> ErsError {
    match err {
        firmica_xades::XadesError::InputTooLarge => ErsError::InputTooLarge,
        _ => ErsError::InvalidInput,
    }
}
