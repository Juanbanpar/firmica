//! Two-step external PDF signing (`prepare_external_sign` / `complete_external_sign`),
//! mirroring EU DSS `getDataToSign` + `signDocument` for remote, hardware, or asynchronous signers.

use crate::{
    byte_range::{locate_and_fill_byte_range, write_hex_contents},
    revision::prepare_signature_revision,
    PadesError, PdfOptions,
};
use der::{Any, Decode, Reader, SliceReader, Tag, Tagged};
use firmica_signing::DigestAlgorithm;
use secrecy::SecretString;
use std::time::SystemTime;

/// Default `/Contents` byte reservation for two-step external signing (128 KiB).
pub const DEFAULT_EXTERNAL_RESERVE_BYTES: usize = 128 * 1024;
/// Minimum explicit `/Contents` byte reservation (`4 KiB`).
pub const MIN_RESERVED_CONTENTS_BYTES: usize = 4 * 1024;
/// Maximum explicit `/Contents` byte reservation (`2 MiB`).
pub const MAX_RESERVED_CONTENTS_BYTES: usize = 2 * 1024 * 1024;

/// Deterministic incremental PDF revision awaiting an externally computed CMS DER signature.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PreparedPdfSignature {
    /// Complete PDF bytes with finalized `/ByteRange` and zero-padded `/Contents` slot.
    pub prepared_pdf: Vec<u8>,
    /// Finalized `/ByteRange` `[0, start, end, tail_len]`.
    pub byte_range: [usize; 4],
    /// Digest algorithm used to compute [`Self::digest`].
    pub digest_algorithm: DigestAlgorithm,
    /// Exact digest of the two `/ByteRange` slices (`prepared_pdf[..start]` and `prepared_pdf[end..]`).
    pub digest: Vec<u8>,
    /// Maximum DER CMS byte length that fits inside `/Contents`.
    pub reserved_contents_bytes: usize,
}

impl PreparedPdfSignature {
    /// Return the exact concatenated `/ByteRange` bytes to be signed by an external signer.
    pub fn data_to_sign(&self) -> Vec<u8> {
        let start = self.byte_range[1];
        let end = self.byte_range[2];
        let mut out = Vec::with_capacity(start + self.byte_range[3]);
        out.extend_from_slice(&self.prepared_pdf[..start]);
        out.extend_from_slice(&self.prepared_pdf[end..]);
        out
    }
}

/// Step 1 of two-step external PDF signing: append the incremental signature revision with
/// deterministic `/ByteRange` and a zero-padded `/Contents` placeholder, and compute the
/// ByteRange digest for an external CMS signer.
pub fn prepare_external_sign(
    pdf: &[u8],
    digest_algorithm: DigestAlgorithm,
    options: &PdfOptions,
    signing_time: SystemTime,
) -> Result<PreparedPdfSignature, PadesError> {
    prepare_external_sign_with_password(pdf, digest_algorithm, options, signing_time, None)
}

/// Password-aware variant of [`prepare_external_sign`].
pub fn prepare_external_sign_with_password(
    pdf: &[u8],
    digest_algorithm: DigestAlgorithm,
    options: &PdfOptions,
    signing_time: SystemTime,
    password: Option<&SecretString>,
) -> Result<PreparedPdfSignature, PadesError> {
    let reserve = resolve_reserved_bytes(
        options.reserved_contents_bytes,
        DEFAULT_EXTERNAL_RESERVE_BYTES,
    )?;
    let (mut output, sig_obj_num) =
        prepare_signature_revision(pdf, options, signing_time, reserve, password)?;
    let (start, end) = locate_and_fill_byte_range(&mut output, pdf.len(), sig_obj_num, reserve)?;
    let tail_len = output.len().saturating_sub(end);
    let digest = digest_algorithm.digest_slices(&[&output[..start], &output[end..]]);
    Ok(PreparedPdfSignature {
        prepared_pdf: output,
        byte_range: [0, start, end, tail_len],
        digest_algorithm,
        digest,
        reserved_contents_bytes: reserve,
    })
}

/// Step 2 of two-step external PDF signing: embed a DER-encoded CMS `ContentInfo` signature
/// (e.g. produced by an HSM, CSC remote signer, or external CAdES engine over
/// [`PreparedPdfSignature::digest`]) into the reserved `/Contents` slot.
pub fn complete_external_sign(
    mut prepared: PreparedPdfSignature,
    cms_der: &[u8],
) -> Result<Vec<u8>, PadesError> {
    if cms_der.is_empty() || cms_der.len() > prepared.reserved_contents_bytes {
        return Err(PadesError::Encoding);
    }
    // Validate DER SEQUENCE framing before writing into `/Contents`.
    let mut reader = SliceReader::new(cms_der).map_err(|_| PadesError::Encoding)?;
    let any = Any::decode(&mut reader).map_err(|_| PadesError::Encoding)?;
    if any.tag() != Tag::Sequence || !reader.is_finished() {
        return Err(PadesError::Encoding);
    }
    let start = prepared.byte_range[1];
    let end = prepared.byte_range[2];
    write_hex_contents(
        &mut prepared.prepared_pdf,
        start,
        end,
        prepared.reserved_contents_bytes,
        cms_der,
    )?;
    Ok(prepared.prepared_pdf)
}

pub(crate) fn resolve_reserved_bytes(
    explicit: Option<usize>,
    default_reserve: usize,
) -> Result<usize, PadesError> {
    match explicit {
        Some(n) if (MIN_RESERVED_CONTENTS_BYTES..=MAX_RESERVED_CONTENTS_BYTES).contains(&n) => {
            Ok(n)
        }
        Some(_) => Err(PadesError::InvalidAppearance),
        None => Ok(default_reserve),
    }
}
