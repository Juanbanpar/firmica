//! Pure-Rust ISO 19005-1 / -2 / -3 / -4 (**PDF/A-1a/1b, PDF/A-2a/2b/2u, PDF/A-3a/3b/3u,
//! PDF/A-4/4e/4f**) conformance auditor.
//!
//! Strictly offline and sans-IO: audits file structure, PDF header & binary comment,
//! encryption/trailer/ID, stream filters, XMP identification & `/Info` synchronization,
//! `/OutputIntents` & embedded ICC profiles, device color spaces, transparency & `ExtGState`,
//! embedded fonts & `/ToUnicode` / `/CIDToGIDMap`, annotations & `/AP /N` / flags, forbidden
//! actions & JavaScript, AcroForms (`/NeedAppearances`, `/XFA`), embedded/associated files
//! (`/AF`, `/AFRelationship`, MIME `/Subtype`, `/ModDate`), optional content (`/OCProperties`),
//! and tagged logical structure (`/MarkInfo`, `/StructTreeRoot`, `/Lang`).

use crate::{
    pdfa::{inspect_pdfa_document, PdfAConformance, PdfAProfile},
    preflight::load_pdf_document,
    PadesError,
};
use lopdf::{Dictionary, Document, Object, ObjectId};
use roxmltree::{Document as XmlDocument, ParsingOptions};
use secrecy::SecretString;
use std::collections::{BTreeMap, BTreeSet};

const MAX_AUDIT_XMP_BYTES: usize = 1024 * 1024;
const MAX_AUDIT_OBJECTS: usize = 200_000;

/// Canonical ISO 19005 PDF/A conformance profile flavor (aligned with EU DSS `PDFAConstraints`
/// and veraPDF profile identifiers).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PdfAFlavor {
    /// ISO 19005-1 Level A (PDF 1.4, accessible + tagged).
    PdfA1a,
    /// ISO 19005-1 Level B (PDF 1.4, basic visual preservation).
    PdfA1b,
    /// ISO 19005-2 Level A (PDF 1.7, accessible + tagged + Unicode).
    PdfA2a,
    /// ISO 19005-2 Level B (PDF 1.7, basic visual preservation).
    PdfA2b,
    /// ISO 19005-2 Level U (PDF 1.7, Unicode text mapping).
    PdfA2u,
    /// ISO 19005-3 Level A (PDF 1.7, accessible + arbitrary `/AF` embedded files).
    PdfA3a,
    /// ISO 19005-3 Level B (PDF 1.7, basic + arbitrary `/AF` embedded files).
    PdfA3b,
    /// ISO 19005-3 Level U (PDF 1.7, Unicode + arbitrary `/AF` embedded files).
    PdfA3u,
    /// ISO 19005-4 (PDF 2.0, base conformance).
    PdfA4,
    /// ISO 19005-4 Engineering (PDF 2.0, 3D/RichMedia engineering extensions).
    PdfA4e,
    /// ISO 19005-4 Embedded Files (PDF 2.0, arbitrary `/AF` embedded files).
    PdfA4f,
}

impl PdfAFlavor {
    /// ISO 19005 part number (`1`, `2`, `3`, or `4`).
    pub const fn part(self) -> u8 {
        match self {
            Self::PdfA1a | Self::PdfA1b => 1,
            Self::PdfA2a | Self::PdfA2b | Self::PdfA2u => 2,
            Self::PdfA3a | Self::PdfA3b | Self::PdfA3u => 3,
            Self::PdfA4 | Self::PdfA4e | Self::PdfA4f => 4,
        }
    }

    /// True for accessible tagged profiles (`1a`, `2a`, `3a`).
    pub const fn requires_tagged_structure(self) -> bool {
        matches!(self, Self::PdfA1a | Self::PdfA2a | Self::PdfA3a)
    }

    /// True for profiles that require Unicode glyph mapping (`/ToUnicode`).
    pub const fn requires_unicode_mapping(self) -> bool {
        matches!(
            self,
            Self::PdfA1a
                | Self::PdfA2a
                | Self::PdfA2u
                | Self::PdfA3a
                | Self::PdfA3u
                | Self::PdfA4
                | Self::PdfA4e
                | Self::PdfA4f
        )
    }

    /// Canonical profile identifier matching EU DSS `PDFAConstraints` / veraPDF (e.g. `"PDF/A-2B"`).
    pub const fn as_dss_profile_id(self) -> &'static str {
        match self {
            Self::PdfA1a => "PDF/A-1A",
            Self::PdfA1b => "PDF/A-1B",
            Self::PdfA2a => "PDF/A-2A",
            Self::PdfA2b => "PDF/A-2B",
            Self::PdfA2u => "PDF/A-2U",
            Self::PdfA3a => "PDF/A-3A",
            Self::PdfA3b => "PDF/A-3B",
            Self::PdfA3u => "PDF/A-3U",
            Self::PdfA4 => "PDF/A-4",
            Self::PdfA4e => "PDF/A-4E",
            Self::PdfA4f => "PDF/A-4F",
        }
    }

    /// Convert a parsed XMP [`PdfAProfile`] into a canonical [`PdfAFlavor`].
    pub fn from_profile(profile: &PdfAProfile) -> Option<Self> {
        match (profile.part, &profile.conformance) {
            (1, Some(PdfAConformance::A)) => Some(Self::PdfA1a),
            (1, Some(PdfAConformance::B)) => Some(Self::PdfA1b),
            (2, Some(PdfAConformance::A)) => Some(Self::PdfA2a),
            (2, Some(PdfAConformance::B)) => Some(Self::PdfA2b),
            (2, Some(PdfAConformance::U)) => Some(Self::PdfA2u),
            (3, Some(PdfAConformance::A)) => Some(Self::PdfA3a),
            (3, Some(PdfAConformance::B)) => Some(Self::PdfA3b),
            (3, Some(PdfAConformance::U)) => Some(Self::PdfA3u),
            (4, None) => Some(Self::PdfA4),
            (4, Some(PdfAConformance::E)) => Some(Self::PdfA4e),
            (4, Some(PdfAConformance::F)) => Some(Self::PdfA4f),
            _ => None,
        }
    }

    /// Parse a user/policy profile label (e.g. `"PDF/A-2B"`, `"2b"`, `"pdfa-4f"`, `"1a"`).
    pub fn parse_label(raw: &str) -> Option<Self> {
        let norm: String = raw
            .trim()
            .to_ascii_uppercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        let trimmed = norm.strip_prefix("PDFA").unwrap_or(&norm);
        match trimmed {
            "1A" => Some(Self::PdfA1a),
            "1B" => Some(Self::PdfA1b),
            "2A" => Some(Self::PdfA2a),
            "2B" => Some(Self::PdfA2b),
            "2U" => Some(Self::PdfA2u),
            "3A" => Some(Self::PdfA3a),
            "3B" => Some(Self::PdfA3b),
            "3U" => Some(Self::PdfA3u),
            "4" => Some(Self::PdfA4),
            "4E" => Some(Self::PdfA4e),
            "4F" => Some(Self::PdfA4f),
            _ => None,
        }
    }
}

/// High-level ISO 19005 conformance category for an audit finding.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PdfACategory {
    /// File header, binary comment, trailer, encryption, xref, stream filters, limits.
    FileStructure,
    /// Color spaces, OutputIntents, ICC profiles, overprint, halftones, transfer functions.
    GraphicsAndColor,
    /// Font embedding, CIDToGIDMap, CMap/Encoding, and `/ToUnicode` mapping.
    Fonts,
    /// Soft masks (`/SMask`), alpha (`CA`/`ca`), blend modes, transparency groups.
    Transparency,
    /// Annotation subtypes, `/AP /N` appearance streams, and `/F` print/visibility flags.
    Annotations,
    /// Forbidden actions (`/JavaScript`, `/Launch`, `/AA`, etc.).
    ActionsAndJavaScript,
    /// XMP `/Metadata` stream, `pdfaid:*` schema, and `/Info` synchronization.
    MetadataAndXmp,
    /// Embedded files (`/Names /EmbeddedFiles`, `/AF`, `/AFRelationship`, MIME/ModDate).
    EmbeddedFiles,
    /// Tagged PDF logical structure (`/MarkInfo`, `/StructTreeRoot`, `/Lang`, `/OCProperties`).
    LogicalStructure,
    /// AcroForm `/NeedAppearances`, `/XFA`, and interactive form / signature widget constraints.
    FormsAndSignatures,
}

impl PdfACategory {
    /// Short machine-readable category label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FileStructure => "file_structure",
            Self::GraphicsAndColor => "graphics_and_color",
            Self::Fonts => "fonts",
            Self::Transparency => "transparency",
            Self::Annotations => "annotations",
            Self::ActionsAndJavaScript => "actions_and_javascript",
            Self::MetadataAndXmp => "metadata_and_xmp",
            Self::EmbeddedFiles => "embedded_files",
            Self::LogicalStructure => "logical_structure",
            Self::FormsAndSignatures => "forms_and_signatures",
        }
    }
}

/// Severity of one PDF/A conformance finding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PdfASeverity {
    /// Normative ISO 19005 violation — document is non-compliant.
    Error,
    /// Non-fatal advisory notice or unchecked optional detail.
    Warning,
}

/// Single ISO 19005 conformance finding produced by [`audit_pdfa`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfAFinding {
    /// ISO 19005 clause reference (e.g. `"ISO 19005-1 §6.3.4"`).
    pub clause: String,
    /// Rule family category.
    pub category: PdfACategory,
    /// Error (normative failure) or Warning (advisory).
    pub severity: PdfASeverity,
    /// Optional PDF indirect object `(obj_num, gen_num)` where the issue was found.
    pub object_id: Option<(u32, u16)>,
    /// Human-readable diagnostic explanation.
    pub message: String,
}

/// Full offline ISO 19005 PDF/A conformance audit report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfAAuditReport {
    /// PDF/A profile declared in the catalog's XMP `/Metadata`, if present.
    pub declared_profile: Option<PdfAProfile>,
    /// Target ISO 19005 flavor audited against (`None` if no valid profile was declared/supplied).
    pub target_flavor: Option<PdfAFlavor>,
    /// `true` iff `target_flavor.is_some()` and zero [`PdfASeverity::Error`] findings were reported.
    pub compliant: bool,
    /// Raw PDF header/catalog version string (e.g. `"1.4"`, `"1.7"`, `"2.0"`).
    pub pdf_version: String,
    /// Number of indirect objects inspected.
    pub checked_objects: usize,
    /// Number of font dictionaries audited.
    pub checked_fonts: usize,
    /// Number of annotation dictionaries audited.
    pub checked_annotations: usize,
    /// Number of embedded FileSpec entries audited.
    pub checked_embedded_files: usize,
    /// All normative errors and advisory warnings.
    pub findings: Vec<PdfAFinding>,
}

impl PdfAAuditReport {
    /// Number of normative [`PdfASeverity::Error`] violations.
    pub fn error_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == PdfASeverity::Error)
            .count()
    }

    /// Number of [`PdfASeverity::Warning`] findings.
    pub fn warning_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == PdfASeverity::Warning)
            .count()
    }

    /// Canonical profile label (e.g. `"PDF/A-2B"`), if a flavor was determined.
    pub fn profile_label(&self) -> Option<&'static str> {
        self.target_flavor.map(PdfAFlavor::as_dss_profile_id)
    }
}

/// Audit a PDF document offline against its XMP-declared ISO 19005 PDF/A profile.
pub fn audit_pdfa(pdf: &[u8]) -> Result<PdfAAuditReport, PadesError> {
    audit_pdfa_with_password(pdf, None, None)
}

/// Audit a PDF document offline against an explicit target [`PdfAFlavor`].
pub fn audit_pdfa_against(pdf: &[u8], target: PdfAFlavor) -> Result<PdfAAuditReport, PadesError> {
    audit_pdfa_with_password(pdf, Some(target), None)
}

/// Password-aware ISO 19005 PDF/A conformance audit (against an explicit `target` flavor
/// or the XMP-declared profile when `target` is `None`).
pub fn audit_pdfa_with_password(
    pdf: &[u8],
    target: Option<PdfAFlavor>,
    password: Option<&SecretString>,
) -> Result<PdfAAuditReport, PadesError> {
    let doc = load_pdf_document(pdf, password)?;
    if doc.objects.len() > MAX_AUDIT_OBJECTS {
        return Err(PadesError::InvalidPdf);
    }

    let declared_profile = inspect_pdfa_document(&doc);
    let resolved_flavor =
        target.or_else(|| declared_profile.as_ref().and_then(PdfAFlavor::from_profile));

    let mut findings = Vec::new();
    let effective_version = effective_pdf_version(pdf, &doc);

    let Some(flavor) = resolved_flavor else {
        findings.push(PdfAFinding {
            clause: "ISO 19005 §6.7".into(),
            category: PdfACategory::MetadataAndXmp,
            severity: PdfASeverity::Error,
            object_id: None,
            message:
                "Document does not declare a valid PDF/A-1/2/3/4 XMP pdfaid identification schema"
                    .into(),
        });
        return Ok(PdfAAuditReport {
            declared_profile,
            target_flavor: None,
            compliant: false,
            pdf_version: effective_version,
            checked_objects: doc.objects.len(),
            checked_fonts: 0,
            checked_annotations: 0,
            checked_embedded_files: 0,
            findings,
        });
    };

    let part = flavor.part();

    // 1. File Structure, Header, Binary Comment, Trailer, Encryption, XRef/ObjStm, Limits
    check_file_structure(pdf, &doc, flavor, &effective_version, &mut findings);

    // 2. XMP Metadata, pdfaid declaration match, and /Info synchronization
    check_xmp_and_info(&doc, flavor, declared_profile.as_ref(), &mut findings);

    // 3. OutputIntents, ICC profile validity, and Color Spaces / Graphics / Transparency
    let output_intent_cs = check_output_intents(&doc, part, &mut findings);
    check_graphics_and_transparency(&doc, part, &output_intent_cs, &mut findings);

    // 4. Fonts & Unicode Mapping
    let checked_fonts = check_fonts(&doc, flavor, &mut findings);

    // 5. Annotations, Actions, JavaScript, and AcroForms
    let checked_annotations = check_annotations_actions_and_forms(&doc, flavor, &mut findings);

    // 6. Embedded Files & Associated Files (/AF)
    let checked_embedded_files = check_embedded_files(&doc, flavor, &mut findings);

    // 7. Logical Structure (Level A) & Optional Content (/OCProperties)
    check_logical_structure_and_ocg(&doc, flavor, &mut findings);

    let compliant = !findings.iter().any(|f| f.severity == PdfASeverity::Error);
    Ok(PdfAAuditReport {
        declared_profile,
        target_flavor: Some(flavor),
        compliant,
        pdf_version: effective_version,
        checked_objects: doc.objects.len(),
        checked_fonts,
        checked_annotations,
        checked_embedded_files,
        findings,
    })
}

fn effective_pdf_version(pdf: &[u8], doc: &Document) -> String {
    if let Ok(catalog) = doc.catalog() {
        if let Ok(ver) = catalog.get(b"Version").and_then(Object::as_name) {
            if let Ok(s) = std::str::from_utf8(ver) {
                return s.to_string();
            }
        }
    }
    if let Some(rest) = pdf.strip_prefix(b"%PDF-") {
        let end = rest
            .iter()
            .position(|&b| b == b'\r' || b == b'\n' || b == b' ')
            .unwrap_or(rest.len().min(8));
        if let Ok(s) = std::str::from_utf8(&rest[..end]) {
            return s.to_string();
        }
    }
    doc.version.clone()
}

fn parse_version_tuple(v: &str) -> Option<(u8, u8)> {
    let mut parts = v.trim().split('.');
    let major = parts.next()?.parse::<u8>().ok()?;
    let minor = parts.next()?.parse::<u8>().ok()?;
    Some((major, minor))
}

fn check_file_structure(
    pdf: &[u8],
    doc: &Document,
    flavor: PdfAFlavor,
    effective_version: &str,
    findings: &mut Vec<PdfAFinding>,
) {
    let part = flavor.part();
    let clause = format!("ISO 19005-{part} §6.1");

    // Header check
    if !pdf.starts_with(b"%PDF-") {
        findings.push(PdfAFinding {
            clause: clause.clone(),
            category: PdfACategory::FileStructure,
            severity: PdfASeverity::Error,
            object_id: None,
            message: "File does not begin with a valid %PDF- header at byte offset 0".into(),
        });
    }

    // Version compatibility per ISO 19005 part
    match (part, parse_version_tuple(effective_version)) {
        (1, Some((1, minor))) if minor <= 4 => {}
        (1, _) => findings.push(PdfAFinding {
            clause: format!("{clause}.2"),
            category: PdfACategory::FileStructure,
            severity: PdfASeverity::Error,
            object_id: None,
            message: format!(
                "PDF/A-1 requires PDF version <= 1.4, found version {effective_version}"
            ),
        }),
        (2 | 3, Some((1, minor))) if minor <= 7 => {}
        (2 | 3, _) => findings.push(PdfAFinding {
            clause: format!("{clause}.2"),
            category: PdfACategory::FileStructure,
            severity: PdfASeverity::Error,
            object_id: None,
            message: format!(
                "PDF/A-{part} requires PDF version 1.0–1.7, found version {effective_version}"
            ),
        }),
        (4, Some((2, 0))) => {}
        (4, _) => findings.push(PdfAFinding {
            clause: format!("{clause}.2"),
            category: PdfACategory::FileStructure,
            severity: PdfASeverity::Error,
            object_id: None,
            message: format!("PDF/A-4 requires PDF version 2.0, found version {effective_version}"),
        }),
        _ => {}
    }

    // Binary comment check: second line must start with '%' and contain >= 4 bytes >= 0x80
    if let Some(first_nl) = pdf.iter().position(|&b| b == b'\n' || b == b'\r') {
        let mut idx = first_nl;
        while idx < pdf.len() && (pdf[idx] == b'\r' || pdf[idx] == b'\n') {
            idx += 1;
        }
        let line_end = pdf[idx..]
            .iter()
            .position(|&b| b == b'\n' || b == b'\r')
            .map(|p| idx + p)
            .unwrap_or(pdf.len().min(idx + 64));
        let line2 = &pdf[idx..line_end];
        let high_bytes = line2.iter().filter(|&&b| b >= 0x80).count();
        if !line2.starts_with(b"%") || high_bytes < 4 {
            findings.push(PdfAFinding {
                clause: format!("{clause}.2"),
                category: PdfACategory::FileStructure,
                severity: PdfASeverity::Error,
                object_id: None,
                message: "PDF header must be followed by a binary comment containing at least 4 bytes >= 0x80".into(),
            });
        }
    }

    // %%EOF check
    let tail = &pdf[pdf.len().saturating_sub(1024)..];
    if !tail.windows(5).any(|w| w == b"%%EOF") {
        findings.push(PdfAFinding {
            clause: format!("{clause}.3"),
            category: PdfACategory::FileStructure,
            severity: PdfASeverity::Error,
            object_id: None,
            message: "Missing %%EOF marker near end of PDF file".into(),
        });
    }

    // Encryption forbidden in all PDF/A parts (1..=4)
    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        findings.push(PdfAFinding {
            clause: format!("{clause}.3"),
            category: PdfACategory::FileStructure,
            severity: PdfASeverity::Error,
            object_id: None,
            message: "PDF encryption (/Encrypt dictionary) is strictly forbidden in PDF/A".into(),
        });
    }

    // Trailer /ID presence (mandatory in PDF/A-2/3/4; recommended in PDF/A-1)
    let has_valid_id = doc
        .trailer
        .get(b"ID")
        .ok()
        .and_then(|o| doc.dereference(o).ok().map(|(_, v)| v))
        .and_then(|o| o.as_array().ok())
        .is_some_and(|arr| arr.len() == 2);
    if !has_valid_id {
        findings.push(PdfAFinding {
            clause: format!("{clause}.3"),
            category: PdfACategory::FileStructure,
            severity: if part >= 2 {
                PdfASeverity::Error
            } else {
                PdfASeverity::Warning
            },
            object_id: None,
            message: "File trailer must include a two-element /ID array".into(),
        });
    }

    // Scan streams and objects for forbidden filters, external files, ObjStm/XRef (in A-1),
    // and PDF/A-1 architectural bounds.
    for (&obj_id, obj) in &doc.objects {
        if let Object::Stream(stream) = obj {
            let d = &stream.dict;
            let ty = d.get(b"Type").and_then(Object::as_name).ok();
            if part == 1 && matches!(ty, Some(b"ObjStm") | Some(b"XRef")) {
                findings.push(PdfAFinding {
                    clause: "ISO 19005-1 §6.1.4".into(),
                    category: PdfACategory::FileStructure,
                    severity: PdfASeverity::Error,
                    object_id: Some(obj_id),
                    message: "PDF 1.5 object streams (/ObjStm) and cross-reference streams (/XRef) are forbidden in PDF/A-1".into(),
                });
            }
            if d.has(b"F") || d.has(b"FFilter") || d.has(b"FDecodeParms") {
                findings.push(PdfAFinding {
                    clause: format!("{clause}.7"),
                    category: PdfACategory::FileStructure,
                    severity: PdfASeverity::Error,
                    object_id: Some(obj_id),
                    message: "External stream references (/F, /FFilter, /FDecodeParms) are forbidden in PDF/A".into(),
                });
            }
            for filter in extract_filter_names(doc, d) {
                if filter == b"LZWDecode" || filter == b"LZW" {
                    findings.push(PdfAFinding {
                        clause: format!("{clause}.10"),
                        category: PdfACategory::FileStructure,
                        severity: PdfASeverity::Error,
                        object_id: Some(obj_id),
                        message: "LZWDecode stream compression filter is forbidden in PDF/A".into(),
                    });
                } else if filter == b"Crypt" {
                    findings.push(PdfAFinding {
                        clause: format!("{clause}.10"),
                        category: PdfACategory::FileStructure,
                        severity: PdfASeverity::Error,
                        object_id: Some(obj_id),
                        message: "Crypt stream filter is forbidden in PDF/A".into(),
                    });
                } else if part == 1 && filter == b"JPXDecode" {
                    findings.push(PdfAFinding {
                        clause: "ISO 19005-1 §6.1.10".into(),
                        category: PdfACategory::FileStructure,
                        severity: PdfASeverity::Error,
                        object_id: Some(obj_id),
                        message: "JPXDecode (JPEG2000) filter is forbidden in PDF/A-1".into(),
                    });
                }
            }
        }
        if part == 1 {
            check_pdfa1_object_limits(obj_id, obj, findings);
        } else if part == 2 || part == 3 {
            check_pdfa23_string_limits(obj_id, obj, part, findings);
        }
    }
}

fn check_pdfa23_string_limits(
    obj_id: ObjectId,
    obj: &Object,
    part: u8,
    findings: &mut Vec<PdfAFinding>,
) {
    match obj {
        Object::String(bytes, _) if bytes.len() > 32_767 => {
            findings.push(PdfAFinding {
                clause: format!("ISO 19005-{part} §6.1.13"),
                category: PdfACategory::FileStructure,
                severity: PdfASeverity::Error,
                object_id: Some(obj_id),
                message: format!(
                    "String length {} exceeds PDF/A-{part} limit of 32767 bytes",
                    bytes.len()
                ),
            });
        }
        Object::Array(arr) => {
            for item in arr {
                check_pdfa23_string_limits(obj_id, item, part, findings);
            }
        }
        Object::Dictionary(d) => {
            for (_, v) in d.iter() {
                check_pdfa23_string_limits(obj_id, v, part, findings);
            }
        }
        Object::Stream(s) => {
            for (_, v) in s.dict.iter() {
                check_pdfa23_string_limits(obj_id, v, part, findings);
            }
        }
        _ => {}
    }
}

fn check_pdfa1_object_limits(obj_id: ObjectId, obj: &Object, findings: &mut Vec<PdfAFinding>) {
    match obj {
        Object::String(bytes, _) if bytes.len() > 65535 => {
            findings.push(PdfAFinding {
                clause: "ISO 19005-1 §6.1.12".into(),
                category: PdfACategory::FileStructure,
                severity: PdfASeverity::Error,
                object_id: Some(obj_id),
                message: format!(
                    "String length {} exceeds PDF/A-1 limit of 65535 bytes",
                    bytes.len()
                ),
            });
        }
        Object::Name(bytes) if bytes.len() > 127 => {
            findings.push(PdfAFinding {
                clause: "ISO 19005-1 §6.1.12".into(),
                category: PdfACategory::FileStructure,
                severity: PdfASeverity::Error,
                object_id: Some(obj_id),
                message: format!(
                    "Name length {} exceeds PDF/A-1 limit of 127 bytes",
                    bytes.len()
                ),
            });
        }
        Object::Array(arr) if arr.len() > 8191 => {
            findings.push(PdfAFinding {
                clause: "ISO 19005-1 §6.1.12".into(),
                category: PdfACategory::FileStructure,
                severity: PdfASeverity::Error,
                object_id: Some(obj_id),
                message: format!(
                    "Array length {} exceeds PDF/A-1 limit of 8191 elements",
                    arr.len()
                ),
            });
        }
        Object::Dictionary(dict) if dict.len() > 4095 => {
            findings.push(PdfAFinding {
                clause: "ISO 19005-1 §6.1.12".into(),
                category: PdfACategory::FileStructure,
                severity: PdfASeverity::Error,
                object_id: Some(obj_id),
                message: format!(
                    "Dictionary entry count {} exceeds PDF/A-1 limit of 4095 entries",
                    dict.len()
                ),
            });
        }
        _ => {}
    }
}

fn check_xmp_and_info(
    doc: &Document,
    flavor: PdfAFlavor,
    declared: Option<&PdfAProfile>,
    findings: &mut Vec<PdfAFinding>,
) {
    let part = flavor.part();
    let clause = format!("ISO 19005-{part} §6.7");

    let Ok(catalog) = doc.catalog() else {
        findings.push(PdfAFinding {
            clause,
            category: PdfACategory::MetadataAndXmp,
            severity: PdfASeverity::Error,
            object_id: None,
            message: "Document catalog dictionary is missing".into(),
        });
        return;
    };

    let Some(meta_ref) = catalog.get(b"Metadata").ok() else {
        findings.push(PdfAFinding {
            clause,
            category: PdfACategory::MetadataAndXmp,
            severity: PdfASeverity::Error,
            object_id: None,
            message: "Catalog /Metadata XMP stream is mandatory in PDF/A".into(),
        });
        return;
    };

    let Ok((meta_id, Object::Stream(stream))) = doc.dereference(meta_ref) else {
        findings.push(PdfAFinding {
            clause,
            category: PdfACategory::MetadataAndXmp,
            severity: PdfASeverity::Error,
            object_id: None,
            message: "Catalog /Metadata entry must resolve to an XMP metadata stream".into(),
        });
        return;
    };

    if stream.dict.get(b"Type").and_then(Object::as_name).ok() != Some(b"Metadata")
        || stream.dict.get(b"Subtype").and_then(Object::as_name).ok() != Some(b"XML")
    {
        findings.push(PdfAFinding {
            clause: clause.clone(),
            category: PdfACategory::MetadataAndXmp,
            severity: PdfASeverity::Error,
            object_id: meta_id,
            message: "XMP /Metadata stream must declare /Type /Metadata and /Subtype /XML".into(),
        });
    }

    if part == 1 && stream.dict.has(b"Filter") {
        findings.push(PdfAFinding {
            clause: "ISO 19005-1 §6.7.2".into(),
            category: PdfACategory::MetadataAndXmp,
            severity: PdfASeverity::Error,
            object_id: meta_id,
            message: "XMP /Metadata stream must not be filtered/compressed in PDF/A-1".into(),
        });
    }

    let raw = stream
        .decompressed_content()
        .unwrap_or_else(|_| stream.content.clone());
    if raw.len() > MAX_AUDIT_XMP_BYTES {
        findings.push(PdfAFinding {
            clause,
            category: PdfACategory::MetadataAndXmp,
            severity: PdfASeverity::Error,
            object_id: meta_id,
            message: "XMP /Metadata stream exceeds 1 MiB audit limit".into(),
        });
        return;
    }

    let Ok(xml_str) = std::str::from_utf8(&raw) else {
        findings.push(PdfAFinding {
            clause,
            category: PdfACategory::MetadataAndXmp,
            severity: PdfASeverity::Error,
            object_id: meta_id,
            message: "XMP /Metadata stream is not valid UTF-8 XML".into(),
        });
        return;
    };

    // Strip optional <?xpacket ...?> processing instructions surrounding <x:xmpmeta> / <rdf:RDF>
    let xml_body = extract_xmp_xml_root(xml_str);
    let parsed_xml = XmlDocument::parse_with_options(
        xml_body,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 50_000,
            ..Default::default()
        },
    );
    let Ok(xmp_doc) = parsed_xml else {
        findings.push(PdfAFinding {
            clause,
            category: PdfACategory::MetadataAndXmp,
            severity: PdfASeverity::Error,
            object_id: meta_id,
            message: "XMP /Metadata stream is not well-formed XML".into(),
        });
        return;
    };

    // Verify pdfaid declaration matches target flavor
    match declared.and_then(PdfAFlavor::from_profile) {
        Some(decl_flavor) if decl_flavor == flavor => {}
        Some(other) => findings.push(PdfAFinding {
            clause: format!("{clause}.11"),
            category: PdfACategory::MetadataAndXmp,
            severity: PdfASeverity::Error,
            object_id: meta_id,
            message: format!(
                "XMP pdfaid declares {}, which does not match target {}",
                other.as_dss_profile_id(),
                flavor.as_dss_profile_id()
            ),
        }),
        None => findings.push(PdfAFinding {
            clause: format!("{clause}.11"),
            category: PdfACategory::MetadataAndXmp,
            severity: PdfASeverity::Error,
            object_id: meta_id,
            message: format!(
                "XMP /Metadata is missing valid pdfaid:part/conformance for {}",
                flavor.as_dss_profile_id()
            ),
        }),
    }

    // PDF/A-4 requires pdfaid:rev (4-digit revision year, e.g. 2020)
    if part == 4 {
        let rev = find_xmp_property(&xmp_doc, "http://www.aiim.org/pdfa/ns/id/", "rev");
        let valid_rev = rev
            .as_deref()
            .is_some_and(|r| r.len() == 4 && r.chars().all(|c| c.is_ascii_digit()));
        if !valid_rev {
            findings.push(PdfAFinding {
                clause: "ISO 19005-4 §6.7.4".into(),
                category: PdfACategory::MetadataAndXmp,
                severity: PdfASeverity::Error,
                object_id: meta_id,
                message:
                    "PDF/A-4 XMP identification requires a 4-digit pdfaid:rev year (e.g. 2020)"
                        .into(),
            });
        }
    }

    // Document Info dictionary checks & XMP synchronization
    if let Ok(info_ref) = doc.trailer.get(b"Info") {
        if let Ok((info_id, Object::Dictionary(info))) = doc.dereference(info_ref) {
            if part == 4 {
                // ISO 19005-4 §6.1.3: Info dict may only be present if it contains ModDate
                // (or PieceInfo exists on Catalog), and ModDate must match xmp:ModifyDate.
                let has_piece_info = catalog.has(b"PieceInfo");
                for (key, _) in info.iter() {
                    if key.as_slice() != b"ModDate" && !has_piece_info {
                        findings.push(PdfAFinding {
                            clause: "ISO 19005-4 §6.1.3".into(),
                            category: PdfACategory::MetadataAndXmp,
                            severity: PdfASeverity::Error,
                            object_id: info_id,
                            message: format!(
                                "PDF/A-4 forbids /Info entry /{} unless /PieceInfo is present",
                                String::from_utf8_lossy(key)
                            ),
                        });
                    }
                }
            } else {
                // ISO 19005-1/2/3 §6.7.3: /Info entries must synchronize with XMP properties.
                let mappings: [(&[u8], &str, &str); 6] = [
                    (b"Title", "http://purl.org/dc/elements/1.1/", "title"),
                    (b"Author", "http://purl.org/dc/elements/1.1/", "creator"),
                    (
                        b"Subject",
                        "http://purl.org/dc/elements/1.1/",
                        "description",
                    ),
                    (b"Keywords", "http://ns.adobe.com/pdf/1.3/", "Keywords"),
                    (b"Creator", "http://ns.adobe.com/xap/1.0/", "CreatorTool"),
                    (b"Producer", "http://ns.adobe.com/pdf/1.3/", "Producer"),
                ];
                for (pdf_key, ns, local) in mappings {
                    if let Some(info_val) = extract_pdf_text_string(info, pdf_key) {
                        let xmp_val = find_xmp_property(&xmp_doc, ns, local);
                        match xmp_val {
                            None => findings.push(PdfAFinding {
                                clause: format!("{clause}.3"),
                                category: PdfACategory::MetadataAndXmp,
                                severity: PdfASeverity::Error,
                                object_id: info_id,
                                message: format!(
                                    "/Info /{} is present but corresponding XMP property '{}' is missing",
                                    String::from_utf8_lossy(pdf_key),
                                    local
                                ),
                            }),
                            Some(xv) if xv.trim() != info_val.trim() => findings.push(PdfAFinding {
                                clause: format!("{clause}.3"),
                                category: PdfACategory::MetadataAndXmp,
                                severity: PdfASeverity::Error,
                                object_id: info_id,
                                message: format!(
                                    "/Info /{} ('{}') does not match XMP '{}' ('{}')",
                                    String::from_utf8_lossy(pdf_key),
                                    info_val.trim(),
                                    local,
                                    xv.trim()
                                ),
                            }),
                            Some(_) => {}
                        }
                    }
                }
            }
        }
    }
}

fn extract_xmp_xml_root(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(start) = trimmed.find("<x:xmpmeta") {
        if let Some(end) = trimmed.rfind("</x:xmpmeta>") {
            return &trimmed[start..end + "</x:xmpmeta>".len()];
        }
    }
    if let Some(start) = trimmed.find("<rdf:RDF") {
        if let Some(end) = trimmed.rfind("</rdf:RDF>") {
            return &trimmed[start..end + "</rdf:RDF>".len()];
        }
    }
    trimmed
}

fn find_xmp_property(doc: &XmlDocument<'_>, ns: &str, local: &str) -> Option<String> {
    for node in doc.descendants().filter(|n| n.is_element()) {
        // Attribute form on rdf:Description
        for attr in node.attributes() {
            if attr.name() == local && attr.namespace() == Some(ns) {
                return Some(attr.value().to_string());
            }
        }
        // Element form (including rdf:Alt/rdf:Seq/rdf:Bag -> rdf:li)
        if node.tag_name().name() == local && node.tag_name().namespace() == Some(ns) {
            if let Some(li_text) = node
                .descendants()
                .find(|d| d.is_element() && d.tag_name().name() == "li")
                .and_then(|li| li.text())
            {
                return Some(li_text.to_string());
            }
            if let Some(t) = node.text() {
                let tr = t.trim();
                if !tr.is_empty() {
                    return Some(tr.to_string());
                }
            }
        }
    }
    None
}

fn extract_pdf_text_string(dict: &Dictionary, key: &[u8]) -> Option<String> {
    let bytes = dict.get(key).ok()?.as_str().ok()?;
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        String::from_utf16(&u16s).ok()
    } else {
        Some(String::from_utf8_lossy(bytes).into_owned())
    }
}

/// Detected ICC color spaces present in valid `/S /GTS_PDFA1` OutputIntents.
#[derive(Default)]
struct OutputIntentColorSpaces {
    has_pdfa_intent: bool,
    has_rgb: bool,
    has_cmyk: bool,
    has_gray: bool,
}

fn check_output_intents(
    doc: &Document,
    part: u8,
    findings: &mut Vec<PdfAFinding>,
) -> OutputIntentColorSpaces {
    let mut out = OutputIntentColorSpaces::default();
    let Ok(catalog) = doc.catalog() else {
        return out;
    };
    let Ok(oi_obj) = catalog.get(b"OutputIntents") else {
        return out;
    };
    let Ok((_, Object::Array(arr))) = doc.dereference(oi_obj) else {
        return out;
    };

    let mut dest_profile_count = 0usize;
    for item in arr {
        let Ok((oi_id, Object::Dictionary(dict))) = doc.dereference(item) else {
            continue;
        };
        if dict.get(b"S").and_then(Object::as_name).ok() != Some(b"GTS_PDFA1") {
            continue;
        }
        out.has_pdfa_intent = true;
        if let Ok(prof_ref) = dict.get(b"DestOutputProfile") {
            dest_profile_count += 1;
            match doc.dereference(prof_ref) {
                Ok((prof_id, Object::Stream(stream))) => {
                    let icc = stream
                        .decompressed_content()
                        .unwrap_or_else(|_| stream.content.clone());
                    // ICC profile header is 128 bytes with signature `acsp` at bytes 36..40
                    // and data color space signature at bytes 16..20.
                    if icc.len() < 128 || &icc[36..40] != b"acsp" {
                        findings.push(PdfAFinding {
                            clause: format!("ISO 19005-{part} §6.2.2"),
                            category: PdfACategory::GraphicsAndColor,
                            severity: PdfASeverity::Error,
                            object_id: prof_id,
                            message: "OutputIntent /DestOutputProfile is not a valid ICC profile (missing 128-byte header or 'acsp' signature)".into(),
                        });
                    } else {
                        match &icc[16..20] {
                            b"RGB " => out.has_rgb = true,
                            b"CMYK" => out.has_cmyk = true,
                            b"GRAY" => out.has_gray = true,
                            other => findings.push(PdfAFinding {
                                clause: format!("ISO 19005-{part} §6.2.2"),
                                category: PdfACategory::GraphicsAndColor,
                                severity: PdfASeverity::Warning,
                                object_id: prof_id,
                                message: format!(
                                    "Unusual ICC OutputIntent color space '{}'",
                                    String::from_utf8_lossy(other)
                                ),
                            }),
                        }
                    }
                }
                _ => findings.push(PdfAFinding {
                    clause: format!("ISO 19005-{part} §6.2.2"),
                    category: PdfACategory::GraphicsAndColor,
                    severity: PdfASeverity::Error,
                    object_id: oi_id,
                    message: "OutputIntent /DestOutputProfile does not resolve to an ICC stream"
                        .into(),
                }),
            }
        }
    }

    if dest_profile_count > 1 {
        findings.push(PdfAFinding {
            clause: format!("ISO 19005-{part} §6.2.2"),
            category: PdfACategory::GraphicsAndColor,
            severity: PdfASeverity::Error,
            object_id: None,
            message:
                "Multiple /GTS_PDFA1 OutputIntents with /DestOutputProfile streams are forbidden"
                    .into(),
        });
    }
    out
}

fn check_graphics_and_transparency(
    doc: &Document,
    part: u8,
    oi: &OutputIntentColorSpaces,
    findings: &mut Vec<PdfAFinding>,
) {
    let mut uses_device_rgb = false;
    let mut uses_device_cmyk = false;
    let mut uses_device_gray = false;

    for (&obj_id, obj) in &doc.objects {
        let dict = match obj {
            Object::Dictionary(d) => d,
            Object::Stream(s) => &s.dict,
            _ => continue,
        };

        // Check /ColorSpace on images, shadings, form transparency groups, etc.
        if let Ok(cs) = dict.get(b"ColorSpace") {
            match cs {
                Object::Name(n) if n == b"DeviceRGB" => uses_device_rgb = true,
                Object::Name(n) if n == b"DeviceCMYK" => uses_device_cmyk = true,
                Object::Name(n) if n == b"DeviceGray" => uses_device_gray = true,
                _ => {}
            }
        }

        // Check content stream operators for device color usage (rg/RG/k/K/g/G)
        if let Object::Stream(stream) = obj {
            let is_content_or_form = stream.dict.get(b"Subtype").and_then(Object::as_name).ok()
                == Some(b"Form")
                || !stream.dict.has(b"Type") && !stream.dict.has(b"Subtype");
            if is_content_or_form {
                if let Ok(content) = stream.decompressed_content() {
                    if let Ok(ops) = lopdf::content::Content::decode(&content) {
                        for op in ops.operations {
                            match op.operator.as_str() {
                                "rg" | "RG" => uses_device_rgb = true,
                                "k" | "K" => uses_device_cmyk = true,
                                "g" | "G" => uses_device_gray = true,
                                _ => {}
                            }
                        }
                    }
                }
            }
        }

        // Forbidden PostScript / OPI / Ref XObjects
        let subtype = dict.get(b"Subtype").and_then(Object::as_name).ok();
        if subtype == Some(b"PS") {
            findings.push(PdfAFinding {
                clause: format!("ISO 19005-{part} §6.2.4"),
                category: PdfACategory::GraphicsAndColor,
                severity: PdfASeverity::Error,
                object_id: Some(obj_id),
                message: "PostScript XObjects (/Subtype /PS) are forbidden in PDF/A".into(),
            });
        }
        if dict.has(b"OPI") {
            findings.push(PdfAFinding {
                clause: format!("ISO 19005-{part} §6.2.4"),
                category: PdfACategory::GraphicsAndColor,
                severity: PdfASeverity::Error,
                object_id: Some(obj_id),
                message: "OPI dictionaries are forbidden in PDF/A".into(),
            });
        }
        if part <= 3 && dict.has(b"Ref") && subtype == Some(b"Form") {
            findings.push(PdfAFinding {
                clause: format!("ISO 19005-{part} §6.2.5"),
                category: PdfACategory::GraphicsAndColor,
                severity: PdfASeverity::Error,
                object_id: Some(obj_id),
                message: "Reference XObjects (/Ref) are forbidden in PDF/A-1/2/3".into(),
            });
        }

        // ExtGState & Image transparency / transfer / halftone / rendering intent checks
        if dict.has(b"TR") {
            findings.push(PdfAFinding {
                clause: format!("ISO 19005-{part} §6.2.8"),
                category: PdfACategory::GraphicsAndColor,
                severity: PdfASeverity::Error,
                object_id: Some(obj_id),
                message: "Transfer function key /TR is forbidden in PDF/A".into(),
            });
        }
        if let Ok(tr2) = dict.get(b"TR2") {
            if tr2.as_name().ok() != Some(b"Default") {
                findings.push(PdfAFinding {
                    clause: format!("ISO 19005-{part} §6.2.8"),
                    category: PdfACategory::GraphicsAndColor,
                    severity: PdfASeverity::Error,
                    object_id: Some(obj_id),
                    message: "Transfer function /TR2 must only have the value /Default in PDF/A"
                        .into(),
                });
            }
        }
        if let Ok(ht_obj) = dict.get(b"HT") {
            if let Ok((_, Object::Dictionary(ht))) = doc.dereference(ht_obj) {
                if ht.has(b"HalftoneName") {
                    findings.push(PdfAFinding {
                        clause: format!("ISO 19005-{part} §6.2.8"),
                        category: PdfACategory::GraphicsAndColor,
                        severity: PdfASeverity::Error,
                        object_id: Some(obj_id),
                        message: "Halftone dictionary must not contain /HalftoneName in PDF/A"
                            .into(),
                    });
                }
                if let Ok(ht_type) = ht.get(b"HalftoneType").and_then(Object::as_i64) {
                    if ht_type != 1 && ht_type != 5 {
                        findings.push(PdfAFinding {
                            clause: format!("ISO 19005-{part} §6.2.8"),
                            category: PdfACategory::GraphicsAndColor,
                            severity: PdfASeverity::Error,
                            object_id: Some(obj_id),
                            message: format!(
                                "HalftoneType {ht_type} is forbidden in PDF/A (only 1 and 5 permitted)"
                            ),
                        });
                    }
                }
            }
        }
        if let Ok(ri) = dict.get(b"RI").and_then(Object::as_name) {
            if !matches!(
                ri,
                b"RelativeColorimetric" | b"AbsoluteColorimetric" | b"Perceptual" | b"Saturation"
            ) {
                findings.push(PdfAFinding {
                    clause: format!("ISO 19005-{part} §6.2.9"),
                    category: PdfACategory::GraphicsAndColor,
                    severity: PdfASeverity::Error,
                    object_id: Some(obj_id),
                    message: format!(
                        "Invalid /RI rendering intent '{}'",
                        String::from_utf8_lossy(ri)
                    ),
                });
            }
        }

        // PDF/A-1 strictly forbids transparency
        if part == 1 {
            if let Ok(smask) = dict.get(b"SMask") {
                if smask.as_name().ok() != Some(b"None") {
                    findings.push(PdfAFinding {
                        clause: "ISO 19005-1 §6.4".into(),
                        category: PdfACategory::Transparency,
                        severity: PdfASeverity::Error,
                        object_id: Some(obj_id),
                        message: "Soft mask (/SMask != /None) transparency is forbidden in PDF/A-1"
                            .into(),
                    });
                }
            }
            for key in [b"CA".as_slice(), b"ca".as_slice()] {
                if let Ok(val) = dict.get(key) {
                    let alpha = match val {
                        Object::Real(f) => Some(*f),
                        Object::Integer(i) => Some(*i as f64),
                        _ => None,
                    };
                    if let Some(a) = alpha {
                        if (a - 1.0).abs() > 1e-6 {
                            findings.push(PdfAFinding {
                                clause: "ISO 19005-1 §6.4".into(),
                                category: PdfACategory::Transparency,
                                severity: PdfASeverity::Error,
                                object_id: Some(obj_id),
                                message: format!(
                                    "Opacity /{} = {a} (< 1.0) is forbidden in PDF/A-1",
                                    String::from_utf8_lossy(key)
                                ),
                            });
                        }
                    }
                }
            }
            if let Ok(bm) = dict.get(b"BM").and_then(Object::as_name) {
                if bm != b"Normal" && bm != b"Compatible" {
                    findings.push(PdfAFinding {
                        clause: "ISO 19005-1 §6.4".into(),
                        category: PdfACategory::Transparency,
                        severity: PdfASeverity::Error,
                        object_id: Some(obj_id),
                        message: format!(
                            "Blend mode /BM /{} is forbidden in PDF/A-1",
                            String::from_utf8_lossy(bm)
                        ),
                    });
                }
            }
            if let Ok(grp) = dict.get(b"Group") {
                if let Ok((_, Object::Dictionary(gdict))) = doc.dereference(grp) {
                    if gdict.get(b"S").and_then(Object::as_name).ok() == Some(b"Transparency") {
                        findings.push(PdfAFinding {
                            clause: "ISO 19005-1 §6.4".into(),
                            category: PdfACategory::Transparency,
                            severity: PdfASeverity::Error,
                            object_id: Some(obj_id),
                            message: "Transparency group (/Group << /S /Transparency >>) is forbidden in PDF/A-1".into(),
                        });
                    }
                }
            }
        }
    }

    // Device color space -> matching GTS_PDFA1 OutputIntent check
    if uses_device_rgb && !oi.has_rgb {
        findings.push(PdfAFinding {
            clause: format!("ISO 19005-{part} §6.2.3"),
            category: PdfACategory::GraphicsAndColor,
            severity: PdfASeverity::Error,
            object_id: None,
            message: "DeviceRGB is used without a matching RGB /GTS_PDFA1 OutputIntent ICC profile"
                .into(),
        });
    }
    if uses_device_cmyk && !oi.has_cmyk {
        findings.push(PdfAFinding {
            clause: format!("ISO 19005-{part} §6.2.3"),
            category: PdfACategory::GraphicsAndColor,
            severity: PdfASeverity::Error,
            object_id: None,
            message:
                "DeviceCMYK is used without a matching CMYK /GTS_PDFA1 OutputIntent ICC profile"
                    .into(),
        });
    }
    if uses_device_gray && !(oi.has_gray || oi.has_rgb || oi.has_cmyk) {
        findings.push(PdfAFinding {
            clause: format!("ISO 19005-{part} §6.2.3"),
            category: PdfACategory::GraphicsAndColor,
            severity: PdfASeverity::Error,
            object_id: None,
            message: "DeviceGray is used without a valid /GTS_PDFA1 OutputIntent ICC profile"
                .into(),
        });
    }
    if !oi.has_pdfa_intent && (uses_device_rgb || uses_device_cmyk || uses_device_gray) {
        // Already reported specific error above; no duplicate needed.
    }
}

fn check_fonts(doc: &Document, flavor: PdfAFlavor, findings: &mut Vec<PdfAFinding>) -> usize {
    let part = flavor.part();
    let mut font_count = 0usize;

    for (&obj_id, obj) in &doc.objects {
        let Object::Dictionary(dict) = obj else {
            continue;
        };
        if dict.get(b"Type").and_then(Object::as_name).ok() != Some(b"Font") {
            continue;
        }
        font_count += 1;
        let subtype = dict.get(b"Subtype").and_then(Object::as_name).ok();
        let base_font = dict
            .get(b"BaseFont")
            .and_then(Object::as_name)
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .unwrap_or_else(|_| "<unnamed>".into());

        // Type3 fonts define glyphs via CharProcs streams (no FontFile required).
        if subtype == Some(b"Type3") {
            if flavor.requires_unicode_mapping() && !dict.has(b"ToUnicode") {
                findings.push(PdfAFinding {
                    clause: format!("ISO 19005-{part} §6.3.8"),
                    category: PdfACategory::Fonts,
                    severity: PdfASeverity::Error,
                    object_id: Some(obj_id),
                    message: format!(
                        "Type3 font '{base_font}' requires /ToUnicode CMap for {}",
                        flavor.as_dss_profile_id()
                    ),
                });
            }
            continue;
        }

        // Composite Type0 fonts delegate embedding to their /DescendantFonts CIDFont.
        if subtype == Some(b"Type0") {
            if flavor.requires_unicode_mapping() && !dict.has(b"ToUnicode") {
                findings.push(PdfAFinding {
                    clause: format!("ISO 19005-{part} §6.3.8"),
                    category: PdfACategory::Fonts,
                    severity: PdfASeverity::Error,
                    object_id: Some(obj_id),
                    message: format!(
                        "Composite Type0 font '{base_font}' requires /ToUnicode CMap for {}",
                        flavor.as_dss_profile_id()
                    ),
                });
            }
            continue;
        }

        // Simple fonts (Type1, MMType1, TrueType) and CIDFonts (CIDFontType0, CIDFontType2):
        // MUST embed their font program in /FontDescriptor.
        let embedded = dict
            .get(b"FontDescriptor")
            .ok()
            .and_then(|fd| doc.dereference(fd).ok())
            .and_then(|(_, o)| o.as_dict().ok())
            .is_some_and(|fd| fd.has(b"FontFile") || fd.has(b"FontFile2") || fd.has(b"FontFile3"));
        if !embedded {
            findings.push(PdfAFinding {
                clause: format!("ISO 19005-{part} §6.3.4"),
                category: PdfACategory::Fonts,
                severity: PdfASeverity::Error,
                object_id: Some(obj_id),
                message: format!(
                    "Font '{base_font}' is not embedded (missing /FontFile, /FontFile2, or /FontFile3 in /FontDescriptor)"
                ),
            });
        }

        if subtype == Some(b"CIDFontType2") && !dict.has(b"CIDToGIDMap") {
            findings.push(PdfAFinding {
                clause: format!("ISO 19005-{part} §6.3.5"),
                category: PdfACategory::Fonts,
                severity: PdfASeverity::Error,
                object_id: Some(obj_id),
                message: format!(
                    "CIDFontType2 '{base_font}' must include /CIDToGIDMap (/Identity or stream)"
                ),
            });
        }

        // Level A/U & PDF/A-4 Unicode mapping check for simple non-standard-encoding fonts
        let is_cid_descendant = matches!(subtype, Some(b"CIDFontType0") | Some(b"CIDFontType2"));
        if !is_cid_descendant && flavor.requires_unicode_mapping() && !dict.has(b"ToUnicode") {
            let std_encoding = dict
                .get(b"Encoding")
                .and_then(Object::as_name)
                .ok()
                .is_some_and(|e| {
                    matches!(
                        e,
                        b"WinAnsiEncoding" | b"MacRomanEncoding" | b"MacExpertEncoding"
                    )
                });
            if !std_encoding {
                findings.push(PdfAFinding {
                    clause: format!("ISO 19005-{part} §6.3.8"),
                    category: PdfACategory::Fonts,
                    severity: PdfASeverity::Error,
                    object_id: Some(obj_id),
                    message: format!(
                        "Font '{base_font}' lacks /ToUnicode CMap required by {}",
                        flavor.as_dss_profile_id()
                    ),
                });
            }
        }
    }

    font_count
}

fn check_annotations_actions_and_forms(
    doc: &Document,
    flavor: PdfAFlavor,
    findings: &mut Vec<PdfAFinding>,
) -> usize {
    let part = flavor.part();
    let mut annot_count = 0usize;

    let forbidden_actions: &[&[u8]] = &[
        b"Launch",
        b"Sound",
        b"Movie",
        b"ResetForm",
        b"ImportData",
        b"JavaScript",
        b"Hide",
        b"SetOCGState",
        b"Rendition",
        b"Trans",
        b"GoTo3DView",
        b"SubmitForm",
    ];

    // Check Catalog-level /OpenAction, /AA, /Names/JavaScript, and /AcroForm
    if let Ok(catalog) = doc.catalog() {
        if catalog.has(b"AA") {
            findings.push(PdfAFinding {
                clause: format!("ISO 19005-{part} §6.6.2"),
                category: PdfACategory::ActionsAndJavaScript,
                severity: PdfASeverity::Error,
                object_id: None,
                message: "Catalog Additional Actions (/AA) dictionary is forbidden in PDF/A".into(),
            });
        }
        if let Ok(oa) = catalog.get(b"OpenAction") {
            if let Ok((oa_id, Object::Dictionary(act))) = doc.dereference(oa) {
                if let Ok(s) = act.get(b"S").and_then(Object::as_name) {
                    if forbidden_actions.contains(&s) {
                        findings.push(PdfAFinding {
                            clause: format!("ISO 19005-{part} §6.6.1"),
                            category: PdfACategory::ActionsAndJavaScript,
                            severity: PdfASeverity::Error,
                            object_id: oa_id,
                            message: format!(
                                "Catalog /OpenAction subtype /{} is forbidden in PDF/A",
                                String::from_utf8_lossy(s)
                            ),
                        });
                    }
                }
            }
        }
        if let Ok(names_obj) = catalog.get(b"Names") {
            if let Ok((names_id, Object::Dictionary(names))) = doc.dereference(names_obj) {
                if names.has(b"JavaScript") {
                    findings.push(PdfAFinding {
                        clause: format!("ISO 19005-{part} §6.6.1"),
                        category: PdfACategory::ActionsAndJavaScript,
                        severity: PdfASeverity::Error,
                        object_id: names_id,
                        message: "Catalog /Names /JavaScript name tree is forbidden in PDF/A"
                            .into(),
                    });
                }
            }
        }
        if let Ok(acro_obj) = catalog.get(b"AcroForm") {
            if let Ok((acro_id, Object::Dictionary(acro))) = doc.dereference(acro_obj) {
                if acro.get(b"NeedAppearances").and_then(Object::as_bool).ok() == Some(true) {
                    findings.push(PdfAFinding {
                        clause: format!("ISO 19005-{part} §6.9"),
                        category: PdfACategory::FormsAndSignatures,
                        severity: PdfASeverity::Error,
                        object_id: acro_id,
                        message: "AcroForm /NeedAppearances must be absent or false in PDF/A"
                            .into(),
                    });
                }
                if acro.has(b"XFA") {
                    findings.push(PdfAFinding {
                        clause: format!("ISO 19005-{part} §6.9"),
                        category: PdfACategory::FormsAndSignatures,
                        severity: PdfASeverity::Error,
                        object_id: acro_id,
                        message: "AcroForm /XFA dynamic forms are forbidden in PDF/A".into(),
                    });
                }
            }
        }
    }

    for (&obj_id, obj) in &doc.objects {
        let Object::Dictionary(dict) = obj else {
            continue;
        };

        // Check any Action dictionary (/Type /Action or /S matching forbidden action)
        let is_action = dict.get(b"Type").and_then(Object::as_name).ok() == Some(b"Action");
        if is_action || dict.has(b"JS") {
            if let Ok(s) = dict.get(b"S").and_then(Object::as_name) {
                if forbidden_actions.contains(&s) {
                    findings.push(PdfAFinding {
                        clause: format!("ISO 19005-{part} §6.6.1"),
                        category: PdfACategory::ActionsAndJavaScript,
                        severity: PdfASeverity::Error,
                        object_id: Some(obj_id),
                        message: format!(
                            "Action subtype /{} is forbidden in PDF/A",
                            String::from_utf8_lossy(s)
                        ),
                    });
                }
            } else if dict.has(b"JS") {
                findings.push(PdfAFinding {
                    clause: format!("ISO 19005-{part} §6.6.1"),
                    category: PdfACategory::ActionsAndJavaScript,
                    severity: PdfASeverity::Error,
                    object_id: Some(obj_id),
                    message: "Embedded JavaScript (/JS) is forbidden in PDF/A".into(),
                });
            }
        }

        // Additional Actions (/AA) forbidden on Pages, Annotations, and Form Fields
        if dict.has(b"AA") {
            let ty = dict.get(b"Type").and_then(Object::as_name).ok();
            if matches!(ty, Some(b"Page") | Some(b"Annot")) || dict.has(b"FT") {
                findings.push(PdfAFinding {
                    clause: format!("ISO 19005-{part} §6.6.2"),
                    category: PdfACategory::ActionsAndJavaScript,
                    severity: PdfASeverity::Error,
                    object_id: Some(obj_id),
                    message: "Additional Actions (/AA) dictionary is forbidden in PDF/A".into(),
                });
            }
        }

        // Annotation auditing
        let is_annot = dict.get(b"Type").and_then(Object::as_name).ok() == Some(b"Annot")
            || (dict.has(b"Subtype") && dict.has(b"Rect"));
        if !is_annot {
            continue;
        }
        let Ok(subtype) = dict.get(b"Subtype").and_then(Object::as_name) else {
            continue;
        };
        // Skip non-annotation dictionaries that happen to carry Subtype+Rect
        if matches!(
            subtype,
            b"Form" | b"Image" | b"Type1" | b"TrueType" | b"Type0"
        ) {
            continue;
        }
        annot_count += 1;

        let subtype_forbidden = match subtype {
            b"Sound" | b"Movie" | b"Screen" => true,
            b"3D" | b"RichMedia" => flavor != PdfAFlavor::PdfA4e,
            b"FileAttachment" => part == 1,
            b"Watermark" => part == 1,
            _ => false,
        };
        if subtype_forbidden {
            findings.push(PdfAFinding {
                clause: format!("ISO 19005-{part} §6.5.2"),
                category: PdfACategory::Annotations,
                severity: PdfASeverity::Error,
                object_id: Some(obj_id),
                message: format!(
                    "Annotation subtype /{} is forbidden in {}",
                    String::from_utf8_lossy(subtype),
                    flavor.as_dss_profile_id()
                ),
            });
        }

        // Annotation flags (/F): Invisible(1), Hidden(2), NoView(32) forbidden; Print(4) required
        let flags = dict.get(b"F").and_then(Object::as_i64).unwrap_or(0);
        if (flags & (1 | 2 | 32)) != 0 {
            findings.push(PdfAFinding {
                clause: format!("ISO 19005-{part} §6.5.3"),
                category: PdfACategory::Annotations,
                severity: PdfASeverity::Error,
                object_id: Some(obj_id),
                message: format!(
                    "Annotation /{} has forbidden visibility flags (/F = {flags}: Invisible/Hidden/NoView must be 0)",
                    String::from_utf8_lossy(subtype)
                ),
            });
        }
        let is_zero_rect = is_zero_area_rect(doc, dict);
        if subtype != b"Popup" && subtype != b"Link" && !is_zero_rect && (flags & 4) == 0 {
            findings.push(PdfAFinding {
                clause: format!("ISO 19005-{part} §6.5.3"),
                category: PdfACategory::Annotations,
                severity: PdfASeverity::Error,
                object_id: Some(obj_id),
                message: format!(
                    "Visible annotation /{} must have the Print flag (bit 3, value 4) set in /F",
                    String::from_utf8_lossy(subtype)
                ),
            });
        }

        // Visible annotations with non-zero Rect require /AP << /N ... >> appearance stream
        if subtype != b"Popup" && subtype != b"Link" && !is_zero_rect {
            let has_ap_n = dict
                .get(b"AP")
                .ok()
                .and_then(|o| doc.dereference(o).ok())
                .and_then(|(_, o)| o.as_dict().ok())
                .is_some_and(|ap| ap.has(b"N"));
            if !has_ap_n {
                findings.push(PdfAFinding {
                    clause: format!("ISO 19005-{part} §6.5.3"),
                    category: PdfACategory::Annotations,
                    severity: PdfASeverity::Error,
                    object_id: Some(obj_id),
                    message: format!(
                        "Visible annotation /{} must define a normal appearance stream (/AP << /N ... >>)",
                        String::from_utf8_lossy(subtype)
                    ),
                });
            }
        }
    }

    annot_count
}

fn is_zero_area_rect(doc: &Document, dict: &Dictionary) -> bool {
    let Ok(rect_obj) = dict.get(b"Rect") else {
        return false;
    };
    let Ok((_, Object::Array(arr))) = doc.dereference(rect_obj) else {
        return false;
    };
    if arr.len() != 4 {
        return false;
    }
    let num = |o: &Object| match o {
        Object::Real(f) => Some(*f),
        Object::Integer(i) => Some(*i as f64),
        _ => None,
    };
    match (num(&arr[0]), num(&arr[1]), num(&arr[2]), num(&arr[3])) {
        (Some(x1), Some(y1), Some(x2), Some(y2)) => {
            (x2 - x1).abs() < 1e-6 || (y2 - y1).abs() < 1e-6
        }
        _ => false,
    }
}

fn check_embedded_files(
    doc: &Document,
    flavor: PdfAFlavor,
    findings: &mut Vec<PdfAFinding>,
) -> usize {
    let part = flavor.part();
    let mut filespec_ids: BTreeSet<ObjectId> = BTreeSet::new();

    // Collect FileSpec objects with /EF (embedded file streams)
    for (&obj_id, obj) in &doc.objects {
        let Object::Dictionary(dict) = obj else {
            continue;
        };
        let is_filespec = dict.get(b"Type").and_then(Object::as_name).ok() == Some(b"Filespec")
            || dict.has(b"EF");
        if is_filespec && dict.has(b"EF") {
            filespec_ids.insert(obj_id);
        }
    }

    // Collect all FileSpec ObjectIds referenced in any /AF array (Catalog, Page, StructElem, etc.)
    let mut af_referenced: BTreeSet<ObjectId> = BTreeSet::new();
    for obj in doc.objects.values() {
        let dict = match obj {
            Object::Dictionary(d) => d,
            Object::Stream(s) => &s.dict,
            _ => continue,
        };
        if let Ok(af_obj) = dict.get(b"AF") {
            if let Ok((_, Object::Array(arr))) = doc.dereference(af_obj) {
                for item in arr {
                    if let Object::Reference(id) = item {
                        af_referenced.insert(*id);
                    }
                }
            }
        }
    }

    for &fs_id in &filespec_ids {
        let Ok(Object::Dictionary(fs_dict)) = doc.get_object(fs_id) else {
            continue;
        };
        match flavor {
            PdfAFlavor::PdfA1a | PdfAFlavor::PdfA1b => {
                findings.push(PdfAFinding {
                    clause: "ISO 19005-1 §6.1.7".into(),
                    category: PdfACategory::EmbeddedFiles,
                    severity: PdfASeverity::Error,
                    object_id: Some(fs_id),
                    message: "Embedded files (/EF) are strictly forbidden in PDF/A-1".into(),
                });
            }
            PdfAFlavor::PdfA2a | PdfAFlavor::PdfA2b | PdfAFlavor::PdfA2u => {
                // ISO 19005-2 §6.8: embedded files must themselves be PDF/A-1 or PDF/A-2.
                if let Some(ef_bytes) = extract_ef_stream_bytes(doc, fs_dict) {
                    let is_pdfa_1_or_2 = ef_bytes.starts_with(b"%PDF-")
                        && inspect_pdfa_bytes_part(&ef_bytes).is_some_and(|p| p == 1 || p == 2);
                    if !is_pdfa_1_or_2 {
                        findings.push(PdfAFinding {
                            clause: "ISO 19005-2 §6.8".into(),
                            category: PdfACategory::EmbeddedFiles,
                            severity: PdfASeverity::Error,
                            object_id: Some(fs_id),
                            message: "PDF/A-2 only allows embedded files that are themselves PDF/A-1 or PDF/A-2 documents".into(),
                        });
                    }
                }
            }
            PdfAFlavor::PdfA4 | PdfAFlavor::PdfA4e => {
                findings.push(PdfAFinding {
                    clause: "ISO 19005-4 §6.9".into(),
                    category: PdfACategory::EmbeddedFiles,
                    severity: PdfASeverity::Error,
                    object_id: Some(fs_id),
                    message: format!(
                        "Embedded files require PDF/A-4f conformance (target is {})",
                        flavor.as_dss_profile_id()
                    ),
                });
            }
            PdfAFlavor::PdfA3a | PdfAFlavor::PdfA3b | PdfAFlavor::PdfA3u | PdfAFlavor::PdfA4f => {
                // ISO 19005-3 §6.8 / ISO 19005-4f §6.9: require /F, /UF, /AFRelationship,
                // /AF reference, embedded stream /Subtype MIME type, and /Params /ModDate.
                if !fs_dict.has(b"F") || !fs_dict.has(b"UF") {
                    findings.push(PdfAFinding {
                        clause: format!("ISO 19005-{part} §6.8"),
                        category: PdfACategory::EmbeddedFiles,
                        severity: PdfASeverity::Error,
                        object_id: Some(fs_id),
                        message: "Embedded Filespec must specify both /F and /UF filenames".into(),
                    });
                }
                if !fs_dict.has(b"AFRelationship") {
                    findings.push(PdfAFinding {
                        clause: format!("ISO 19005-{part} §6.8"),
                        category: PdfACategory::EmbeddedFiles,
                        severity: PdfASeverity::Error,
                        object_id: Some(fs_id),
                        message: "Embedded Filespec must declare /AFRelationship (e.g. /Alternative, /Data, /Source, /Supplement)".into(),
                    });
                }
                if !af_referenced.contains(&fs_id) {
                    findings.push(PdfAFinding {
                        clause: format!("ISO 19005-{part} §6.8"),
                        category: PdfACategory::EmbeddedFiles,
                        severity: PdfASeverity::Error,
                        object_id: Some(fs_id),
                        message:
                            "Embedded Filespec must be linked from an Associated Files (/AF) array"
                                .into(),
                    });
                }
                if let Some(ef_dict) = extract_ef_stream_dict(doc, fs_dict) {
                    if !ef_dict.has(b"Subtype") {
                        findings.push(PdfAFinding {
                            clause: format!("ISO 19005-{part} §6.8"),
                            category: PdfACategory::EmbeddedFiles,
                            severity: PdfASeverity::Error,
                            object_id: Some(fs_id),
                            message:
                                "Embedded file stream must declare a MIME media type in /Subtype"
                                    .into(),
                        });
                    }
                    let has_mod_date = ef_dict
                        .get(b"Params")
                        .ok()
                        .and_then(|o| doc.dereference(o).ok())
                        .and_then(|(_, o)| o.as_dict().ok())
                        .is_some_and(|p| p.has(b"ModDate"));
                    if !has_mod_date {
                        findings.push(PdfAFinding {
                            clause: format!("ISO 19005-{part} §6.8"),
                            category: PdfACategory::EmbeddedFiles,
                            severity: PdfASeverity::Error,
                            object_id: Some(fs_id),
                            message: "Embedded file stream must declare /Params << /ModDate ... >>"
                                .into(),
                        });
                    }
                }
            }
        }
    }

    filespec_ids.len()
}

fn extract_ef_stream_dict<'a>(
    doc: &'a Document,
    fs_dict: &'a Dictionary,
) -> Option<&'a Dictionary> {
    let ef = fs_dict.get(b"EF").ok()?;
    let (_, Object::Dictionary(ef_map)) = doc.dereference(ef).ok()? else {
        return None;
    };
    let target = ef_map.get(b"UF").or_else(|_| ef_map.get(b"F")).ok()?;
    let (_, Object::Stream(stream)) = doc.dereference(target).ok()? else {
        return None;
    };
    Some(&stream.dict)
}

fn extract_ef_stream_bytes(doc: &Document, fs_dict: &Dictionary) -> Option<Vec<u8>> {
    let ef = fs_dict.get(b"EF").ok()?;
    let (_, Object::Dictionary(ef_map)) = doc.dereference(ef).ok()? else {
        return None;
    };
    let target = ef_map.get(b"UF").or_else(|_| ef_map.get(b"F")).ok()?;
    let (_, Object::Stream(stream)) = doc.dereference(target).ok()? else {
        return None;
    };
    Some(
        stream
            .decompressed_content()
            .unwrap_or_else(|_| stream.content.clone()),
    )
}

fn inspect_pdfa_bytes_part(bytes: &[u8]) -> Option<u8> {
    let doc = Document::load_mem(bytes).ok()?;
    inspect_pdfa_document(&doc).map(|p| p.part)
}

fn check_logical_structure_and_ocg(
    doc: &Document,
    flavor: PdfAFlavor,
    findings: &mut Vec<PdfAFinding>,
) {
    let part = flavor.part();
    let Ok(catalog) = doc.catalog() else {
        return;
    };

    // Optional Content (/OCProperties)
    if let Ok(oc_obj) = catalog.get(b"OCProperties") {
        if part == 1 {
            findings.push(PdfAFinding {
                clause: "ISO 19005-1 §6.1.11".into(),
                category: PdfACategory::LogicalStructure,
                severity: PdfASeverity::Error,
                object_id: None,
                message: "Optional Content (/OCProperties layers) is forbidden in PDF/A-1".into(),
            });
        } else if let Ok((oc_id, Object::Dictionary(oc))) = doc.dereference(oc_obj) {
            if let Ok(d_obj) = oc.get(b"D") {
                if let Ok((_, Object::Dictionary(d_dict))) = doc.dereference(d_obj) {
                    if d_dict.has(b"AS") {
                        findings.push(PdfAFinding {
                            clause: format!("ISO 19005-{part} §6.9"),
                            category: PdfACategory::LogicalStructure,
                            severity: PdfASeverity::Error,
                            object_id: oc_id,
                            message: "Optional Content default config must not contain /AS (usage application dictionaries) in PDF/A".into(),
                        });
                    }
                }
            }
        }
    }

    // Tagged PDF requirements for Level A (1a, 2a, 3a)
    if flavor.requires_tagged_structure() {
        let marked = catalog
            .get(b"MarkInfo")
            .ok()
            .and_then(|o| doc.dereference(o).ok())
            .and_then(|(_, o)| o.as_dict().ok())
            .and_then(|mi| mi.get(b"Marked").and_then(Object::as_bool).ok())
            == Some(true);
        if !marked {
            findings.push(PdfAFinding {
                clause: format!("ISO 19005-{part} §6.8.2"),
                category: PdfACategory::LogicalStructure,
                severity: PdfASeverity::Error,
                object_id: None,
                message: format!(
                    "{} requires Catalog /MarkInfo << /Marked true >>",
                    flavor.as_dss_profile_id()
                ),
            });
        }
        if !catalog.has(b"StructTreeRoot") {
            findings.push(PdfAFinding {
                clause: format!("ISO 19005-{part} §6.8.3"),
                category: PdfACategory::LogicalStructure,
                severity: PdfASeverity::Error,
                object_id: None,
                message: format!(
                    "{} requires a logical structure tree (/StructTreeRoot)",
                    flavor.as_dss_profile_id()
                ),
            });
        }
        if !catalog.has(b"Lang") {
            findings.push(PdfAFinding {
                clause: format!("ISO 19005-{part} §6.8.4"),
                category: PdfACategory::LogicalStructure,
                severity: PdfASeverity::Warning,
                object_id: None,
                message: format!(
                    "{} recommends declaring document primary natural language in Catalog /Lang",
                    flavor.as_dss_profile_id()
                ),
            });
        }
    }
}

fn extract_filter_names<'a>(doc: &'a Document, dict: &'a Dictionary) -> Vec<&'a [u8]> {
    let Ok(filter_obj) = dict.get(b"Filter") else {
        return Vec::new();
    };
    let resolved = doc
        .dereference(filter_obj)
        .map(|(_, o)| o)
        .unwrap_or(filter_obj);
    match resolved {
        Object::Name(n) => vec![n.as_slice()],
        Object::Array(arr) => arr.iter().filter_map(|item| item.as_name().ok()).collect(),
        _ => Vec::new(),
    }
}

/// Export a [`PdfAAuditReport`] summary map (`key -> value`) for EU DSS / CLI JSON reporting.
pub fn pdfa_audit_summary_fields(report: &PdfAAuditReport) -> BTreeMap<&'static str, String> {
    let mut map = BTreeMap::new();
    map.insert(
        "profile",
        report.profile_label().unwrap_or("NOT_PDFA").to_string(),
    );
    map.insert("compliant", report.compliant.to_string());
    map.insert("pdf_version", report.pdf_version.clone());
    map.insert("error_count", report.error_count().to_string());
    map.insert("warning_count", report.warning_count().to_string());
    map
}
