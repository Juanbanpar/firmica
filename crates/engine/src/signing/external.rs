//! Generic two-phase external digest/message signing across CAdES, PAdES, XAdES,
//! JAdES, and CB-AdES.
//!
//! Designed for asynchronous or remote signing backends that sign a digest or
//! `ToBeSigned` payload outside Firmica's synchronous [`SigningKey`] trait — such
//! as Cloud KMS (AWS KMS, GCP KMS, Azure Key Vault), Web eID, WebAuthn, hardware
//! security modules, or browser extensions:
//!
//! 1. Call [`PreparedExternalSignature::prepare`] (or [`PreparedExternalSignature::prepare_at`])
//!    to run full certificate-constraint, size-limit, and format preflight checks and
//!    capture the exact digest (or `tbs` bytes for message-only algorithms).
//! 2. Transmit `prepared.digest_bytes()` (or `prepared.tbs_bytes()`) to the external
//!    signer asynchronously.
//! 3. Call [`PreparedExternalSignature::finalize`] with the returned signature bytes
//!    (DER or IEEE P1363 `r || s` for ECDSA, raw big-endian for RSA, raw for EdDSA).
//!    `finalize` splices the real signature into the prepared container and
//!    **cryptographically verifies** the final assembled document against the exact
//!    reviewed leaf certificate before returning any output.

use super::{ApprovalError, SigningReview};
use crate::verification::{verify_at, Verification};
use base64::{
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL},
    Engine,
};
use firmica_signing::{
    ecdsa_encoding::{ecdsa_der_to_fixed, ecdsa_fixed_to_der, normalize_ecdsa_signature_to_der},
    format::Format,
    verification::Integrity,
    CertificateIdentity, DigestAlgorithm, Signature, SignatureAlgorithm, SigningCapability,
    SigningError, SigningInput, SigningKey,
};
use firmica_validation::{assess_document_signing, current_time};
use std::time::SystemTime;

/// Failure during two-phase external signing preparation or finalization.
#[non_exhaustive]
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum ExternalSignError {
    /// Document, certificate, or format preflight failed.
    #[error(transparent)]
    Approval(#[from] ApprovalError),
    /// Two-phase external signing does not support this format (e.g. ASiC containers).
    #[error("two-phase external signing is not supported for this format")]
    UnsupportedFormat,
    /// Could not determine key parameters from the leaf certificate.
    #[error("unsupported or unrecognized signing certificate key algorithm")]
    UnsupportedKey,
    /// The external signature bytes were malformed or did not match the algorithm encoding.
    #[error("invalid external signature encoding")]
    InvalidSignatureEncoding,
    /// The signature placeholder could not be uniquely located or patched.
    #[error("failed to splice external signature into prepared document")]
    PatchFailed,
    /// The assembled document failed mandatory cryptographic verification against the
    /// selected leaf certificate.
    #[error(
        "finalized signature failed cryptographic verification against the selected certificate"
    )]
    VerificationFailed,
}

/// Prepared document with a unique sentinel signature awaiting an external signature.
///
/// Consumed by [`Self::finalize`]. Cannot be cloned or reused.
pub struct PreparedExternalSignature {
    algorithm: SignatureAlgorithm,
    digest: Vec<u8>,
    tbs: Option<Vec<u8>>,
    certificate_der: Vec<u8>,
    format: Format,
    original_document: Vec<u8>,
    template_bytes: Vec<u8>,
    sentinel: Vec<u8>,
    prepared_at: SystemTime,
}

impl PreparedExternalSignature {
    /// Prepare `document` for two-phase external signing using the current clock.
    ///
    /// Runs the exact same certificate-constraint, size-limit, and format preflight
    /// checks as [`SigningReview::prepare`] before any external signature call occurs.
    pub fn prepare(
        document_name: impl Into<String>,
        document: Vec<u8>,
        identity: &CertificateIdentity,
        algorithm: SignatureAlgorithm,
        format: impl Into<Format>,
    ) -> Result<Self, ExternalSignError> {
        Self::prepare_at(
            document_name,
            document,
            identity,
            algorithm,
            format,
            current_time(),
            None,
        )
    }

    /// Deterministic-clock, password-aware variant of [`Self::prepare`].
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_at(
        document_name: impl Into<String>,
        document: Vec<u8>,
        identity: &CertificateIdentity,
        algorithm: SignatureAlgorithm,
        format: impl Into<Format>,
        now: SystemTime,
        pdf_password: Option<secrecy::SecretString>,
    ) -> Result<Self, ExternalSignError> {
        let format = format.into();
        if matches!(format, Format::Asic(_)) {
            return Err(ExternalSignError::UnsupportedFormat);
        }

        let sentinel = make_sentinel_signature(&identity.certificate_der, algorithm, now)?;
        let capabilities = if algorithm.is_message_only() {
            SigningCapability::message_only_for_key_algorithms(&[algorithm])
        } else {
            SigningCapability::for_key_algorithms(&[algorithm])
        };

        let review = SigningReview::prepare_headless_at(
            document_name.into(),
            document.clone(),
            identity,
            &capabilities,
            algorithm,
            format.clone(),
            now,
            pdf_password,
        )?;

        let mut key = SentinelCaptureKey {
            identity: identity.clone(),
            capabilities,
            sentinel: sentinel.clone(),
            captured_digest: None,
            captured_tbs: None,
        };
        let template_bytes = review.approve().sign_at(&mut key, now)?;
        let digest = key.captured_digest.ok_or(ExternalSignError::PatchFailed)?;

        Ok(Self {
            algorithm,
            digest,
            tbs: key.captured_tbs,
            certificate_der: identity.certificate_der.clone(),
            format,
            original_document: document,
            template_bytes,
            sentinel,
            prepared_at: now,
        })
    }

    /// Signature algorithm bound to this prepared signature.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// Digest algorithm corresponding to [`Self::digest_bytes`].
    pub fn digest_algorithm(&self) -> DigestAlgorithm {
        self.algorithm.digest()
    }

    /// Exact pre-computed hash bytes to pass to a digest-signing backend (Cloud KMS,
    /// PKCS#11 `C_Sign` digest, Web eID, CSC `/signHash`).
    pub fn digest_bytes(&self) -> &[u8] {
        &self.digest
    }

    /// Raw `ToBeSigned` message bytes when the encoder invoked the key in message mode
    /// (always present for message-only algorithms like Ed25519/Ed448/ML-DSA/SLH-DSA
    /// and for formats that supply full `ToBeSigned` bytes).
    pub fn tbs_bytes(&self) -> Option<&[u8]> {
        self.tbs.as_deref()
    }

    /// Leaf X.509 certificate DER bound to this prepared signature.
    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    /// Splice `raw_signature` returned by the external signer into the prepared
    /// document and **cryptographically verify** the assembled signature against the
    /// exact selected leaf certificate before returning the bytes.
    ///
    /// For ECDSA algorithms, accepts either ASN.1 DER `SEQUENCE { r, s }` or raw
    /// fixed-width IEEE P1363 `r || s`.
    pub fn finalize(self, raw_signature: &[u8]) -> Result<Vec<u8>, ExternalSignError> {
        let normalized_sig = normalize_ecdsa_signature_to_der(self.algorithm, raw_signature)
            .map_err(|_| ExternalSignError::InvalidSignatureEncoding)?;

        let assembled = match &self.format {
            Format::Cades(_) => {
                patch_der_octet_string(&self.template_bytes, &self.sentinel, &normalized_sig)?
            }
            Format::Pades(_) => patch_pades_contents_signature(
                &self.template_bytes,
                &self.sentinel,
                &normalized_sig,
            )?,
            Format::Xades(_) => {
                let old_val = format_xml_or_jws_sig(&self.sentinel, self.algorithm)?;
                let new_val = format_xml_or_jws_sig(&normalized_sig, self.algorithm)?;
                replace_unique_bytes(
                    &self.template_bytes,
                    B64.encode(old_val).as_bytes(),
                    B64.encode(new_val).as_bytes(),
                )?
            }
            Format::Jades(_) => {
                let old_val = format_xml_or_jws_sig(&self.sentinel, self.algorithm)?;
                let new_val = format_xml_or_jws_sig(&normalized_sig, self.algorithm)?;
                replace_unique_bytes(
                    &self.template_bytes,
                    B64URL.encode(old_val).as_bytes(),
                    B64URL.encode(new_val).as_bytes(),
                )?
            }
            Format::Cbades(_) => {
                let old_val = format_xml_or_jws_sig(&self.sentinel, self.algorithm)?;
                let new_val = format_xml_or_jws_sig(&normalized_sig, self.algorithm)?;
                replace_unique_bytes(&self.template_bytes, &old_val, &new_val)?
            }
            _ => return Err(ExternalSignError::UnsupportedFormat),
        };

        let detached_orig =
            is_detached_format(&self.format).then_some(self.original_document.as_slice());
        match verify_at(&assembled, detached_orig, self.prepared_at) {
            Verification::Signatures(signatures)
                if !signatures.is_empty()
                    && signatures
                        .iter()
                        .all(|s| s.check.status == Integrity::Valid)
                    && signatures.iter().any(|s| {
                        s.check.certificate_der.as_deref() == Some(self.certificate_der.as_slice())
                    }) =>
            {
                Ok(assembled)
            }
            _ => Err(ExternalSignError::VerificationFailed),
        }
    }
}

fn is_detached_format(format: &Format) -> bool {
    match format {
        Format::Cades(opts) => opts.mode == firmica_signing::format::ContentMode::Detached,
        Format::Xades(opts) => opts.mode == firmica_signing::format::XmlMode::Detached,
        Format::Cbades(opts) => opts.detached,
        _ => false,
    }
}

fn format_xml_or_jws_sig(
    sig: &[u8],
    algorithm: SignatureAlgorithm,
) -> Result<Vec<u8>, ExternalSignError> {
    if let Some(coord_len) = algorithm.ecdsa_coord_len() {
        ecdsa_der_to_fixed(sig, coord_len).map_err(|_| ExternalSignError::InvalidSignatureEncoding)
    } else {
        Ok(sig.to_vec())
    }
}

fn make_sentinel_signature(
    cert_der: &[u8],
    algorithm: SignatureAlgorithm,
    now: SystemTime,
) -> Result<Vec<u8>, ExternalSignError> {
    if let Some(coord_len) = algorithm.ecdsa_coord_len() {
        let mut r = vec![0x00u8; coord_len];
        let mut s = vec![0x00u8; coord_len];
        for (i, b) in r.iter_mut().enumerate() {
            *b = (0x41u8).wrapping_add((i as u8).wrapping_mul(17));
        }
        r[0] = 0x5A;
        for (i, b) in s.iter_mut().enumerate() {
            *b = (0x23u8).wrapping_add((i as u8).wrapping_mul(29));
        }
        s[0] = 0x3C;
        let mut raw = Vec::with_capacity(coord_len * 2);
        raw.extend_from_slice(&r);
        raw.extend_from_slice(&s);
        return ecdsa_fixed_to_der(&raw, coord_len).map_err(|_| ExternalSignError::PatchFailed);
    }
    if algorithm == SignatureAlgorithm::Ed25519 {
        return Ok(deterministic_pattern(64, 0x67, 19));
    }
    if algorithm == SignatureAlgorithm::Ed448 {
        return Ok(deterministic_pattern(114, 0x73, 23));
    }
    let assessment =
        assess_document_signing(cert_der, now).map_err(|_| ExternalSignError::UnsupportedKey)?;
    let mod_bytes = (assessment
        .rsa_modulus_bits()
        .ok_or(ExternalSignError::UnsupportedKey)?
        / 8) as usize;
    Ok(deterministic_pattern(mod_bytes, 0xA5, 31))
}

fn deterministic_pattern(len: usize, seed: u8, step: u8) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, b) in out.iter_mut().enumerate() {
        *b = seed.wrapping_add((i as u8).wrapping_mul(step));
    }
    out
}

struct SentinelCaptureKey {
    identity: CertificateIdentity,
    capabilities: Vec<SigningCapability>,
    sentinel: Vec<u8>,
    captured_digest: Option<Vec<u8>>,
    captured_tbs: Option<Vec<u8>>,
}

impl SigningKey for SentinelCaptureKey {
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
        }) || self.captured_digest.is_some()
        {
            return Err(SigningError::UnsupportedOperation);
        }
        if let SigningInput::Message(msg) = input {
            self.captured_tbs = Some(msg.to_vec());
        }
        let digest = input.digest_for(algorithm)?;
        self.captured_digest = Some(digest);
        Ok(Signature {
            algorithm,
            value: self.sentinel.clone(),
        })
    }
}

fn replace_unique_bytes(
    haystack: &[u8],
    needle: &[u8],
    replacement: &[u8],
) -> Result<Vec<u8>, ExternalSignError> {
    if needle.is_empty() {
        return Err(ExternalSignError::PatchFailed);
    }
    let mut matches = haystack
        .windows(needle.len())
        .enumerate()
        .filter_map(|(i, w)| (w == needle).then_some(i));
    let Some(pos) = matches.next() else {
        return Err(ExternalSignError::PatchFailed);
    };
    if matches.next().is_some() {
        return Err(ExternalSignError::PatchFailed);
    }
    let mut out = Vec::with_capacity(haystack.len() - needle.len() + replacement.len());
    out.extend_from_slice(&haystack[..pos]);
    out.extend_from_slice(replacement);
    out.extend_from_slice(&haystack[pos + needle.len()..]);
    Ok(out)
}

fn patch_pades_contents_signature(
    pdf: &[u8],
    sentinel: &[u8],
    real_sig: &[u8],
) -> Result<Vec<u8>, ExternalSignError> {
    let sentinel_upper = to_hex(sentinel, true);
    let sentinel_lower = to_hex(sentinel, false);
    let (pos, uppercase) = if let Some(p) = find_unique_subslice(pdf, sentinel_upper.as_bytes())? {
        (p, true)
    } else if let Some(p) = find_unique_subslice(pdf, sentinel_lower.as_bytes())? {
        (p, false)
    } else {
        return Err(ExternalSignError::PatchFailed);
    };

    if sentinel.len() == real_sig.len() {
        let rep_hex = to_hex(real_sig, uppercase);
        let mut out = pdf.to_vec();
        out[pos..pos + rep_hex.len()].copy_from_slice(rep_hex.as_bytes());
        return Ok(out);
    }

    let open = pdf[..pos]
        .iter()
        .rposition(|&b| b == b'<')
        .ok_or(ExternalSignError::PatchFailed)?;
    let close = pdf[pos..]
        .iter()
        .position(|&b| b == b'>')
        .map(|off| pos + off)
        .ok_or(ExternalSignError::PatchFailed)?;
    let hex_slice = &pdf[open + 1..close];
    let cms_padded = decode_hex(hex_slice)?;
    let (_, cms_len, cms_hdr) =
        parse_der_header(&cms_padded).map_err(|()| ExternalSignError::PatchFailed)?;
    let cms_total = cms_hdr + cms_len;
    if cms_total > cms_padded.len() {
        return Err(ExternalSignError::PatchFailed);
    }
    let patched_cms = patch_der_octet_string(&cms_padded[..cms_total], sentinel, real_sig)?;
    let patched_hex = to_hex(&patched_cms, uppercase);
    if patched_hex.len() > hex_slice.len() {
        return Err(ExternalSignError::PatchFailed);
    }
    let mut out = pdf.to_vec();
    out[open + 1..open + 1 + patched_hex.len()].copy_from_slice(patched_hex.as_bytes());
    out[open + 1 + patched_hex.len()..close].fill(b'0');
    Ok(out)
}

/// Replace the unique `OCTET STRING` (`0x04`) whose value equals `sentinel` inside a DER tree
/// with `replacement`, re-encoding all enclosing TLV lengths cleanly.
pub(crate) fn patch_der_octet_string(
    der: &[u8],
    sentinel: &[u8],
    replacement: &[u8],
) -> Result<Vec<u8>, ExternalSignError> {
    let (out, count) = patch_der_node(der, sentinel, replacement)?;
    match count {
        1 => Ok(out),
        _ => Err(ExternalSignError::PatchFailed),
    }
}

fn patch_der_node(
    node: &[u8],
    sentinel: &[u8],
    replacement: &[u8],
) -> Result<(Vec<u8>, usize), ExternalSignError> {
    let (tag, len, hdr) = parse_der_header(node).map_err(|()| ExternalSignError::PatchFailed)?;
    if hdr + len != node.len() {
        return Err(ExternalSignError::PatchFailed);
    }
    let val = &node[hdr..];
    if tag == 0x04 && val == sentinel {
        return Ok((encode_der_tlv(0x04, replacement), 1));
    }
    if tag & 0x20 == 0 {
        return Ok((node.to_vec(), 0));
    }
    let mut new_children = Vec::with_capacity(val.len());
    let mut cursor = 0usize;
    let mut total_hits = 0usize;
    while cursor < val.len() {
        let (_, clen, chdr) =
            parse_der_header(&val[cursor..]).map_err(|()| ExternalSignError::PatchFailed)?;
        let end = cursor + chdr + clen;
        if end > val.len() {
            return Err(ExternalSignError::PatchFailed);
        }
        let (patched_child, hits) = patch_der_node(&val[cursor..end], sentinel, replacement)?;
        total_hits += hits;
        new_children.extend_from_slice(&patched_child);
        cursor = end;
    }
    if total_hits == 0 {
        Ok((node.to_vec(), 0))
    } else {
        Ok((encode_der_tlv(tag, &new_children), total_hits))
    }
}

fn encode_der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 5);
    out.push(tag);
    if val.len() < 0x80 {
        out.push(val.len() as u8);
    } else if val.len() <= 0xFF {
        out.push(0x81);
        out.push(val.len() as u8);
    } else if val.len() <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(val.len() as u16).to_be_bytes());
    } else if val.len() <= 0xFF_FFFF {
        out.push(0x83);
        let b = (val.len() as u32).to_be_bytes();
        out.extend_from_slice(&b[1..4]);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(val.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(val);
    out
}

fn parse_der_header(input: &[u8]) -> Result<(u8, usize, usize), ()> {
    let tag = *input.first().ok_or(())?;
    let first = *input.get(1).ok_or(())?;
    if first < 0x80 {
        Ok((tag, first as usize, 2))
    } else {
        let num_bytes = (first & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err(());
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        Ok((tag, len, 2 + num_bytes))
    }
}

fn find_unique_subslice(
    haystack: &[u8],
    needle: &[u8],
) -> Result<Option<usize>, ExternalSignError> {
    if needle.is_empty() {
        return Ok(None);
    }
    let mut iter = haystack
        .windows(needle.len())
        .enumerate()
        .filter_map(|(i, w)| (w == needle).then_some(i));
    let first = iter.next();
    if iter.next().is_some() {
        return Err(ExternalSignError::PatchFailed);
    }
    Ok(first)
}

fn to_hex(bytes: &[u8], uppercase: bool) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if uppercase {
            out.push_str(&format!("{b:02X}"));
        } else {
            out.push_str(&format!("{b:02x}"));
        }
    }
    out
}

fn decode_hex(hex: &[u8]) -> Result<Vec<u8>, ExternalSignError> {
    if !hex.len().is_multiple_of(2) {
        return Err(ExternalSignError::PatchFailed);
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, ExternalSignError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ExternalSignError::PatchFailed),
    }
}
