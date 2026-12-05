//! Owned format choices shared by protocol decoding, review and encoders.
//! Contains no parsers, platform dependencies or authorization decisions.

/// Maximum number of visual signature placements per PDF signature.
pub const MAX_APPEARANCE_PLACEMENTS: usize = 512;

/// Maximum UTF-8 byte length of a PDF signature metadata entry (`/Reason`,
/// `/Location`, or `/ContactInfo`).
pub const MAX_PDF_METADATA_BYTES: usize = 256;

/// Minimum allowed explicit PDF appearance font size in points (`layer2FontSize`).
pub const MIN_APPEARANCE_FONT_SIZE: u8 = 4;

/// Maximum allowed explicit PDF appearance font size in points (`layer2FontSize`).
pub const MAX_APPEARANCE_FONT_SIZE: u8 = 72;

/// Check whether a PDF signature metadata string (`/Reason`, `/Location`, or
/// `/ContactInfo`) is nonempty, bounded, and free of control characters.
pub fn is_valid_pdf_metadata(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_PDF_METADATA_BYTES
        && !value.chars().any(char::is_control)
}

/// Check whether a visible PDF appearance label fits the built-in Helvetica
/// WinAnsi font and size/line bounds (covers ASCII and Western European text,
/// including Spanish accents).
pub fn supports_appearance_text(text: &str) -> bool {
    text.len() <= 2048 && text.lines().count() <= 8 && text.chars().all(is_winansi_appearance_char)
}

fn is_winansi_appearance_char(ch: char) -> bool {
    matches!(
        ch,
        '\n'
            | '\u{0020}'..='\u{007E}'
            | '\u{00A0}'..='\u{00FF}'
            | '€'
            | '‚'
            | 'ƒ'
            | '„'
            | '…'
            | '†'
            | '‡'
            | 'ˆ'
            | '‰'
            | 'Š'
            | '‹'
            | 'Œ'
            | 'Ž'
            | '‘'
            | '’'
            | '“'
            | '”'
            | '•'
            | '–'
            | '—'
            | '˜'
            | '™'
            | 'š'
            | '›'
            | 'œ'
            | 'ž'
            | 'Ÿ'
    )
}

/// Whether CMS embeds the exact document bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContentMode {
    /// Include an OCTET STRING, including for empty content.
    Attached,
    /// Omit eContent; verification requires the original document.
    Detached,
}

/// One visual placement of the signature on a specific PDF page.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SignaturePlacement {
    /// One-based page number.
    pub page: u32,
    /// Lower-left x/y and upper-right x/y, within the page MediaBox.
    pub rectangle: [f32; 4],
}

/// Relative placement of a hand-drawn signature when combined with text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DrawingPosition {
    /// Place the drawing above the text lines.
    #[default]
    AboveText,
    /// Place the drawing on the left beside the text lines.
    BesideText,
}

/// Built-in PDF Type 1 font family for visible signature text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AppearanceFont {
    /// PDF standard `Courier` family (`layer2FontFamily=0`).
    Courier,
    /// PDF standard `Helvetica` family (`layer2FontFamily=1`, Firmica default).
    #[default]
    Helvetica,
    /// PDF standard `Times-Roman` family (`layer2FontFamily=2`).
    Times,
}

/// Built-in PDF Type 1 font style (`layer2FontStyle` 0..=3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AppearanceFontStyle {
    /// Regular weight and upright posture (`layer2FontStyle=0`).
    #[default]
    Normal,
    /// Bold weight (`layer2FontStyle=1`).
    Bold,
    /// Italic / oblique posture (`layer2FontStyle=2`).
    Italic,
    /// Bold weight and italic / oblique posture (`layer2FontStyle=3`).
    BoldItalic,
}

impl AppearanceFont {
    /// Exact PDF Standard 14 Type 1 `/BaseFont` name for this family and style.
    pub const fn base_font(self, style: AppearanceFontStyle) -> &'static str {
        match (self, style) {
            (Self::Courier, AppearanceFontStyle::Normal) => "Courier",
            (Self::Courier, AppearanceFontStyle::Bold) => "Courier-Bold",
            (Self::Courier, AppearanceFontStyle::Italic) => "Courier-Oblique",
            (Self::Courier, AppearanceFontStyle::BoldItalic) => "Courier-BoldOblique",
            (Self::Helvetica, AppearanceFontStyle::Normal) => "Helvetica",
            (Self::Helvetica, AppearanceFontStyle::Bold) => "Helvetica-Bold",
            (Self::Helvetica, AppearanceFontStyle::Italic) => "Helvetica-Oblique",
            (Self::Helvetica, AppearanceFontStyle::BoldItalic) => "Helvetica-BoldOblique",
            (Self::Times, AppearanceFontStyle::Normal) => "Times-Roman",
            (Self::Times, AppearanceFontStyle::Bold) => "Times-Bold",
            (Self::Times, AppearanceFontStyle::Italic) => "Times-Italic",
            (Self::Times, AppearanceFontStyle::BoldItalic) => "Times-BoldItalic",
        }
    }
}

/// Visual layout styling for a PDF signature appearance box.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppearanceStyle {
    /// How the freehand drawing is positioned relative to the text.
    pub drawing_position: DrawingPosition,
    /// Draw a thin border around the signature box.
    pub border: bool,
    /// PDF Standard 14 font family for visible signature text.
    pub font_family: AppearanceFont,
    /// PDF Standard 14 font style for visible signature text.
    pub font_style: AppearanceFontStyle,
    /// Optional maximum font size in points (`4..=72`); still clamped to fit the box.
    pub font_size: Option<u8>,
}

/// Deferred page selection for browser PAdES `signaturePage` / `signaturePages`
/// before the PDF's total page count is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageTarget {
    /// One explicit 1-based page number.
    Page(u32),
    /// Page counted from the end (`1` = last page / `-1`, `2` = second-to-last / `-2`).
    FromEnd(u32),
    /// Inclusive range of 1-based page numbers (`start..=end`).
    Range(u32, u32),
    /// Every page in the document (`signaturePages=all`).
    All,
}

/// Optional PDF signature appearance in page user-space coordinates.
#[derive(Clone, Debug, PartialEq)]
pub struct Appearance {
    /// Visual placements across one or more PDF pages.
    ///
    /// The first placement holds the `/Sig` widget annotation; additional
    /// placements render matching visual stamps within the same signed revision.
    pub placements: Vec<SignaturePlacement>,
    /// Fixed multiline label as rendered on each placement.
    pub text: String,
    /// Optional template to resolve from the selected certificate during review preparation.
    pub template: Option<SignatureTemplate>,
    /// Freehand strokes using normalized 0–1000 coordinates from the top left.
    pub drawing: Vec<Vec<[u16; 2]>>,
    /// Layout and border styling for each placement box.
    pub style: AppearanceStyle,
}

impl Appearance {
    /// Build a single-placement appearance with fixed text and no drawing.
    pub fn single(page: u32, rectangle: [f32; 4], text: String) -> Self {
        Self {
            placements: vec![SignaturePlacement { page, rectangle }],
            text,
            template: None,
            drawing: Vec::new(),
            style: AppearanceStyle::default(),
        }
    }

    /// One-based page number of the primary signature widget, when present.
    pub fn primary_page(&self) -> Option<u32> {
        self.placements.first().map(|placement| placement.page)
    }

    /// Sorted, deduplicated one-based page numbers carrying this appearance.
    pub fn page_numbers(&self) -> Vec<u32> {
        let mut pages: Vec<u32> = self.placements.iter().map(|p| p.page).collect();
        pages.sort_unstable();
        pages.dedup();
        pages
    }
}

/// Template for generating visible signature text from the selected certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureTemplate {
    /// Template body supporting AutoFirma-style `$$...$$` placeholders.
    pub body: String,
    /// Whether locale-dependent defaults (fallbacks and `$$SIGNDATE$$`) use Spanish.
    pub spanish: bool,
}

impl SignatureTemplate {
    /// Default multi-line signature text template for Spanish or English.
    pub fn default_body(spanish: bool) -> &'static str {
        if spanish {
            "Firmado por $$SUBJECTCN$$\nEmisor: $$ISSUERCN$$\nFecha: $$SIGNDATE=dd/MM/yyyy$$"
        } else {
            "Signed by $$SUBJECTCN$$\nIssuer: $$ISSUERCN$$\nDate: $$SIGNDATE=yyyy-MM-dd$$"
        }
    }

    /// Construct the default template for the requested locale.
    pub fn standard(spanish: bool) -> Self {
        Self {
            body: Self::default_body(spanish).to_owned(),
            spanish,
        }
    }
}

/// Certificate display claims used to render a [`SignatureTemplate`].
///
/// These are unauthenticated certificate claims for visual display only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TemplateFields {
    /// Subject common name or organization.
    pub subject_cn: Option<String>,
    /// Issuer common name or organization.
    pub issuer_cn: Option<String>,
    /// Subject organization (`O`).
    pub subject_o: Option<String>,
    /// Subject given name (`givenName`).
    pub given_name: Option<String>,
    /// Subject surname (`SN`).
    pub surname: Option<String>,
    /// Subject serial number attribute (`2.5.4.5`).
    pub subject_serial: Option<String>,
    /// Certificate serial number in uppercase hexadecimal.
    pub cert_serial: Option<String>,
    /// Optional signature reason (`signatureReason` / `/Reason`).
    pub reason: Option<String>,
    /// Optional signature production location (`signatureProductionCity` / `/Location`).
    pub location: Option<String>,
    /// Optional signer contact info (`contactInfo` / `/ContactInfo`).
    pub contact_info: Option<String>,
}

/// UTC calendar components reported by the device clock for template rendering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TemplateDate {
    /// Four-digit year.
    pub year: u16,
    /// Month (1–12).
    pub month: u8,
    /// Day of month (1–31).
    pub day: u8,
    /// Hour (0–23, UTC).
    pub hour: u8,
    /// Minute (0–59, UTC).
    pub minute: u8,
    /// Second (0–59, UTC).
    pub second: u8,
}

/// Render a [`SignatureTemplate`] into concrete display text.
///
/// Supports `$$SUBJECTCN$$`, `$$ISSUERCN$$`, `$$SUBJECTO$$`, `$$GIVENNAME$$`,
/// `$$SURNAME$$`, `$$SUBJECTSERIAL$$`, `$$CERTSERIAL$$`, `$$REASON$$`,
/// `$$LOCATION$$`, `$$CONTACTINFO$$`, `$$SIGNDATE$$`, `$$SIGNDATETIME$$`, and
/// `$$SIGNDATE=<pattern>$$` (with `yyyy`, `MM`, `dd`, `HH`, `mm`, `ss` tokens).
pub fn render_signature_template(
    template: &SignatureTemplate,
    fields: &TemplateFields,
    date: Option<TemplateDate>,
) -> String {
    let unnamed = if template.spanish {
        "Sin nombre"
    } else {
        "Unnamed"
    };
    let bounded = |value: Option<&str>, fallback: &str| -> String {
        let raw = value.unwrap_or(fallback);
        let mut chars = raw.chars();
        let mut out: String = chars.by_ref().take(80).collect();
        if chars.next().is_some() {
            out.push('…');
        }
        out
    };
    let subject_cn = bounded(fields.subject_cn.as_deref(), unnamed);
    let issuer_cn = bounded(fields.issuer_cn.as_deref(), unnamed);
    let subject_o = bounded(fields.subject_o.as_deref(), "");
    let given_name = bounded(fields.given_name.as_deref(), "");
    let surname = bounded(fields.surname.as_deref(), "");
    let subject_serial = bounded(fields.subject_serial.as_deref(), "");
    let cert_serial = bounded(fields.cert_serial.as_deref(), "");
    let reason = bounded(fields.reason.as_deref(), "");
    let location = bounded(fields.location.as_deref(), "");
    let contact_info = bounded(fields.contact_info.as_deref(), "");

    let format_date = |pattern: &str| -> String {
        use std::fmt::Write;
        let Some(date) = date else {
            return String::new();
        };
        let mut result = String::with_capacity(pattern.len() + 8);
        let bytes = pattern.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let rest = &pattern[i..];
            if rest.starts_with("yyyy") {
                let _ = write!(result, "{:04}", date.year);
                i += 4;
            } else if rest.starts_with("MM") {
                let _ = write!(result, "{:02}", date.month);
                i += 2;
            } else if rest.starts_with("dd") {
                let _ = write!(result, "{:02}", date.day);
                i += 2;
            } else if rest.starts_with("HH") {
                let _ = write!(result, "{:02}", date.hour);
                i += 2;
            } else if rest.starts_with("mm") {
                let _ = write!(result, "{:02}", date.minute);
                i += 2;
            } else if rest.starts_with("ss") {
                let _ = write!(result, "{:02}", date.second);
                i += 2;
            } else {
                let ch = rest.chars().next().unwrap();
                result.push(ch);
                i += ch.len_utf8();
            }
        }
        result
    };

    let default_date = if template.spanish {
        format_date("dd/MM/yyyy")
    } else {
        format_date("yyyy-MM-dd")
    };
    let default_datetime = if date.is_none() {
        String::new()
    } else if template.spanish {
        format!("{} UTC", format_date("dd/MM/yyyy HH:mm"))
    } else {
        format!("{} UTC", format_date("yyyy-MM-dd HH:mm"))
    };

    let mut rendered = String::with_capacity(template.body.len() + 64);
    let mut rest = template.body.as_str();
    while let Some(start) = rest.find("$$") {
        rendered.push_str(&rest[..start]);
        let after_start = &rest[start + 2..];
        let Some(end) = after_start.find("$$") else {
            rendered.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let token = &after_start[..end];
        match token {
            "SUBJECTCN" => rendered.push_str(&subject_cn),
            "ISSUERCN" => rendered.push_str(&issuer_cn),
            "SUBJECTO" => rendered.push_str(&subject_o),
            "GIVENNAME" => rendered.push_str(&given_name),
            "SURNAME" => rendered.push_str(&surname),
            "SUBJECTSERIAL" => rendered.push_str(&subject_serial),
            "CERTSERIAL" => rendered.push_str(&cert_serial),
            "REASON" => rendered.push_str(&reason),
            "LOCATION" => rendered.push_str(&location),
            "CONTACTINFO" => rendered.push_str(&contact_info),
            "SIGNDATE" => rendered.push_str(&default_date),
            "SIGNDATETIME" => rendered.push_str(&default_datetime),
            _ if token.starts_with("SIGNDATE=") => {
                let pattern = &token["SIGNDATE=".len()..];
                if !pattern.is_empty()
                    && pattern.len() <= 32
                    && !pattern.chars().any(char::is_control)
                {
                    rendered.push_str(&format_date(pattern));
                } else {
                    rendered.push_str(&default_date);
                }
            }
            _ => {
                // Keep unknown markers verbatim rather than silently dropping user text.
                rendered.push_str("$$");
                rendered.push_str(token);
                rendered.push_str("$$");
            }
        }
        rest = &after_start[end + 2..];
    }
    rendered.push_str(rest);

    // Drop lines that became blank only after optional placeholder expansion.
    rendered
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// PDF signature placement and optional dictionary metadata.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PdfOptions {
    /// `None` creates an invisible widget on the first page.
    pub appearance: Option<Appearance>,
    /// Deferred page targets (such as AutoFirma `signaturePage=-1` or
    /// `signaturePages=all`) resolved against the PDF's page count during review
    /// preparation or signing. Empty once resolved to concrete placements.
    pub deferred_pages: Vec<PageTarget>,
    /// Optional `/Reason` entry in the PDF signature dictionary.
    pub reason: Option<String>,
    /// Optional `/Location` entry in the PDF signature dictionary.
    pub location: Option<String>,
    /// Optional `/ContactInfo` entry in the PDF signature dictionary.
    pub contact_info: Option<String>,
}

/// Placement of content relative to an XML Signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XmlMode {
    /// Insert into UTF-8 XML; sign canonical XML without comments.
    Enveloped,
    /// Embed exact bytes in a base64 ds:Object inside the signature.
    Enveloping,
    /// Embed exact bytes outside the signature in the same output document.
    /// AutoFirma's internally detached form, not an external URI.
    Detached,
}

/// Complete format choices bound to an immutable document review.
// Held once per document; keeping PdfOptions unboxed avoids indirection at call sites.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum Format {
    /// CMS/CAdES content placement.
    Cades(ContentMode),
    /// Incremental PDF signature with optional visible placements.
    Pades(PdfOptions),
    /// XML signature with fixed local references and transforms.
    Xades(XmlMode),
}

impl From<ContentMode> for Format {
    fn from(mode: ContentMode) -> Self {
        Self::Cades(mode)
    }
}

impl Format {
    /// Display label for the format and content placement.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Cades(ContentMode::Attached) => "CAdES (attached)",
            Self::Cades(ContentMode::Detached) => "CAdES (detached)",
            Self::Pades(_) => "PAdES",
            Self::Xades(XmlMode::Enveloped) => "XAdES (enveloped)",
            Self::Xades(XmlMode::Enveloping) => "XAdES (enveloping)",
            Self::Xades(XmlMode::Detached) => "XAdES (internally detached)",
        }
    }
    /// Suggested output extension, without a leading dot.
    pub fn extension(&self) -> &'static str {
        match self {
            Self::Cades(_) => "csig",
            Self::Pades(_) => "pdf",
            Self::Xades(_) => "xsig",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_autofirma_style_placeholders_and_custom_dates() {
        let fields = TemplateFields {
            subject_cn: Some("María Pérez Gómez".into()),
            issuer_cn: Some("AC FNMT Usuarios".into()),
            subject_o: None,
            given_name: Some("María".into()),
            surname: Some("Pérez Gómez".into()),
            subject_serial: Some("IDCES-12345678A".into()),
            cert_serial: Some("01AB".into()),
            reason: Some("Aprobación".into()),
            location: Some("A Coruña".into()),
            contact_info: Some("soporte@ejemplo.es".into()),
        };
        let date = Some(TemplateDate {
            year: 2026,
            month: 12,
            day: 4,
            hour: 9,
            minute: 5,
            second: 7,
        });
        let standard = SignatureTemplate::standard(true);
        assert_eq!(
            render_signature_template(&standard, &fields, date),
            "Firmado por María Pérez Gómez\nEmisor: AC FNMT Usuarios\nFecha: 04/12/2026"
        );
        let custom = SignatureTemplate {
            body: "$$GIVENNAME$$ $$SURNAME$$ ($$SUBJECTSERIAL$$)\n$$SUBJECTO$$\n$$SIGNDATE=dd/MM/yyyy HH:mm:ss$$ · #$$CERTSERIAL$$".into(),
            spanish: true,
        };
        assert_eq!(
            render_signature_template(&custom, &fields, date),
            "María Pérez Gómez (IDCES-12345678A)\n04/12/2026 09:05:07 · #01AB"
        );
    }

    #[test]
    fn preserves_unknown_tokens_and_deduplicates_page_numbers() {
        let template = SignatureTemplate {
            body: "Signed by $$SUBJECTCN$$\n$$SIGNDATETIME$$\n$$UNKNOWN$$".into(),
            spanish: false,
        };
        assert_eq!(
            render_signature_template(&template, &TemplateFields::default(), None),
            "Signed by Unnamed\n$$UNKNOWN$$"
        );
        let appearance = Appearance {
            placements: vec![
                SignaturePlacement {
                    page: 3,
                    rectangle: [0.0, 0.0, 10.0, 10.0],
                },
                SignaturePlacement {
                    page: 1,
                    rectangle: [0.0, 0.0, 10.0, 10.0],
                },
                SignaturePlacement {
                    page: 3,
                    rectangle: [20.0, 20.0, 30.0, 30.0],
                },
            ],
            text: "ok".into(),
            template: None,
            drawing: Vec::new(),
            style: AppearanceStyle::default(),
        };
        assert_eq!(appearance.primary_page(), Some(3));
        assert_eq!(appearance.page_numbers(), vec![1, 3]);
    }
}
