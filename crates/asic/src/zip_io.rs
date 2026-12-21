use crate::{
    AsicError, AsicKind, ASIC_E_MIMETYPE, ASIC_S_MIMETYPE, MAX_CONTAINER_BYTES,
    MAX_DECOMPRESSED_TOTAL_BYTES, MAX_ENTRIES, MAX_ENTRY_NAME_BYTES,
};
use std::{
    collections::BTreeMap,
    io::{Cursor, Read, Write},
};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

/// Validated in-memory view of an ASiC ZIP container.
pub(crate) struct ParsedContainer {
    pub(crate) kind: AsicKind,
    pub(crate) entries: BTreeMap<String, Vec<u8>>,
}

/// Validate a ZIP entry name against path traversal, control characters, and reserved paths.
///
/// When `payload` is `true`, rejects `mimetype` and any path inside `META-INF/`.
/// When `root_only` is `true` (ASiC-S), also rejects nested directories (`/`).
pub(crate) fn validate_entry_name(
    name: &str,
    payload: bool,
    root_only: bool,
) -> Result<(), AsicError> {
    if name.is_empty()
        || name.len() > MAX_ENTRY_NAME_BYTES
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains('\\')
        || name.chars().any(|ch| ch.is_control())
    {
        return Err(AsicError::InvalidName);
    }
    if root_only && name.contains('/') {
        return Err(AsicError::InvalidName);
    }
    for segment in name.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(AsicError::InvalidName);
        }
    }
    if payload && (name == "mimetype" || name.starts_with("META-INF/")) {
        return Err(AsicError::InvalidName);
    }
    Ok(())
}

/// Read and strictly validate an ASiC-S or ASiC-E ZIP archive within memory and entry bounds.
///
/// Follows ETSI EN 319 162-1 §4.2.1 container identification precedence:
/// 1. Uncompressed first-entry `mimetype` (rejecting compressed, misplaced, or unknown `mimetype`).
/// 2. ZIP archive comment (`mimetype=application/vnd.etsi.asic-s+zip` / `asic-e+zip`) when
///    no `mimetype` entry exists.
/// 3. `META-INF/` structure heuristics fallback when neither `mimetype` entry nor comment is present.
pub(crate) fn read_container(bytes: &[u8]) -> Result<ParsedContainer, AsicError> {
    if bytes.len() > MAX_CONTAINER_BYTES {
        return Err(AsicError::InputTooLarge);
    }
    let cursor = Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor).map_err(|_| AsicError::InvalidContainer)?;
    let entry_count = archive.len();
    if entry_count == 0 {
        return Err(AsicError::InvalidContainer);
    }
    if entry_count > MAX_ENTRIES {
        return Err(AsicError::InputTooLarge);
    }

    let archive_comment = std::str::from_utf8(archive.comment())
        .ok()
        .map(str::trim)
        .map(str::to_owned);

    let mut total_decompressed = 0usize;
    let mut kind = None;
    let mut entries = BTreeMap::new();

    for idx in 0..entry_count {
        let entry = archive
            .by_index(idx)
            .map_err(|_| AsicError::InvalidContainer)?;
        if entry.is_symlink()
            || entry
                .unix_mode()
                .is_some_and(|m| (m & 0o170000) == 0o120000)
        {
            return Err(AsicError::InvalidContainer);
        }
        let name = entry
            .name()
            .map_err(|_| AsicError::InvalidContainer)?
            .into_owned();
        if entry.is_dir() {
            let trimmed = name.trim_end_matches('/');
            if !trimmed.is_empty() {
                validate_entry_name(trimmed, false, false)
                    .map_err(|_| AsicError::InvalidContainer)?;
            }
            continue;
        }
        validate_entry_name(&name, false, false).map_err(|_| AsicError::InvalidContainer)?;

        let remaining = MAX_DECOMPRESSED_TOTAL_BYTES.saturating_sub(total_decompressed);
        let mut buf = Vec::new();
        let read_limit = u64::try_from(remaining.saturating_add(1)).unwrap_or(u64::MAX);
        entry
            .take(read_limit)
            .read_to_end(&mut buf)
            .map_err(|_| AsicError::InvalidContainer)?;
        if buf.len() > remaining {
            return Err(AsicError::InputTooLarge);
        }
        total_decompressed = total_decompressed.saturating_add(buf.len());

        // ETSI EN 319 162-1 §4.2.1: if `mimetype` exists, it MUST be entry 0 and Stored.
        if name == "mimetype" {
            if idx != 0 {
                return Err(AsicError::InvalidContainer);
            }
            let entry_meta = archive
                .by_index(0)
                .map_err(|_| AsicError::InvalidContainer)?;
            if entry_meta.compression() != CompressionMethod::Stored {
                return Err(AsicError::InvalidContainer);
            }
            let mime = std::str::from_utf8(&buf).map_err(|_| AsicError::InvalidContainer)?;
            kind = match mime {
                ASIC_S_MIMETYPE => Some(AsicKind::Simple),
                ASIC_E_MIMETYPE => Some(AsicKind::Extended),
                _ => return Err(AsicError::UnsupportedContainer),
            };
        }

        if entries.insert(name, buf).is_some() {
            return Err(AsicError::InvalidContainer);
        }
    }

    // Fallback 2: ZIP archive comment `mimetype=...` (ETSI EN 319 162-1 §4.2.1).
    if kind.is_none() {
        if let Some(comment) = archive_comment.as_deref() {
            if let Some(mime) = comment.strip_prefix("mimetype=") {
                kind = match mime.trim() {
                    ASIC_S_MIMETYPE => Some(AsicKind::Simple),
                    ASIC_E_MIMETYPE => Some(AsicKind::Extended),
                    _ => return Err(AsicError::UnsupportedContainer),
                };
            }
        }
    }

    // Fallback 3: `META-INF/` heuristics when neither `mimetype` entry nor comment is present.
    if kind.is_none() {
        kind = infer_asic_kind_from_entries(&entries);
    }

    let Some(kind) = kind else {
        return Err(AsicError::InvalidContainer);
    };
    Ok(ParsedContainer { kind, entries })
}

fn infer_asic_kind_from_entries(entries: &BTreeMap<String, Vec<u8>>) -> Option<AsicKind> {
    let mut has_asic_e_marker = false;
    let mut has_asic_s_marker = false;
    let mut root_payload_count = 0usize;
    let mut nested_payload = false;

    for name in entries.keys() {
        if let Some(leaf) = name.strip_prefix("META-INF/") {
            if !leaf.contains('/') {
                if leaf == "manifest.xml"
                    || (leaf.contains("ASiCManifest") && leaf.ends_with(".xml"))
                    || (leaf.starts_with("ASiCArchiveManifest") && leaf.ends_with(".xml"))
                    || (leaf.contains("ASiCEvidenceRecordManifest") && leaf.ends_with(".xml"))
                    || (leaf.starts_with("signatures")
                        && leaf != "signatures.xml"
                        && leaf.ends_with(".xml"))
                    || (leaf.starts_with("signature")
                        && leaf != "signature.p7s"
                        && leaf.ends_with(".p7s"))
                {
                    has_asic_e_marker = true;
                } else if matches!(
                    leaf,
                    "signature.p7s"
                        | "signatures.xml"
                        | "timestamp.tst"
                        | "evidencerecord.ers"
                        | "evidencerecord.xml"
                ) {
                    has_asic_s_marker = true;
                }
            }
        } else if name != "mimetype" {
            if name.contains('/') {
                nested_payload = true;
            } else {
                root_payload_count += 1;
            }
        }
    }

    if has_asic_e_marker {
        Some(AsicKind::Extended)
    } else if has_asic_s_marker && root_payload_count == 1 && !nested_payload {
        Some(AsicKind::Simple)
    } else {
        None
    }
}

/// Write an ASiC ZIP container with uncompressed `mimetype` as entry 0 followed by entries.
pub(crate) fn write_container(
    mimetype: &str,
    entries: &[(&str, &[u8])],
) -> Result<Vec<u8>, AsicError> {
    if entries.len() + 1 > MAX_ENTRIES {
        return Err(AsicError::InputTooLarge);
    }
    let total: usize = mimetype.len() + entries.iter().map(|(_, data)| data.len()).sum::<usize>();
    if total > MAX_DECOMPRESSED_TOTAL_BYTES {
        return Err(AsicError::InputTooLarge);
    }

    let mut out = Cursor::new(Vec::with_capacity(total.min(64 * 1024) + 512));
    {
        let mut writer = ZipWriter::new(&mut out);
        let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer
            .start_file("mimetype", stored)
            .map_err(|_| AsicError::InvalidContainer)?;
        writer
            .write_all(mimetype.as_bytes())
            .map_err(|_| AsicError::InvalidContainer)?;

        let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in entries {
            writer
                .start_file(*name, deflated)
                .map_err(|_| AsicError::InvalidContainer)?;
            writer
                .write_all(data)
                .map_err(|_| AsicError::InvalidContainer)?;
        }
        writer.finish().map_err(|_| AsicError::InvalidContainer)?;
    }
    let bytes = out.into_inner();
    if bytes.len() > MAX_CONTAINER_BYTES {
        return Err(AsicError::InputTooLarge);
    }
    Ok(bytes)
}
