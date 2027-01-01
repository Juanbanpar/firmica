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

/// Maximum decoded byte size of a browser PDF rubric image (`signatureRubricImage`).
pub const MAX_RUBRIC_IMAGE_BYTES: usize = 256 * 1024;

/// Maximum width or height in pixels of a visible PDF rubric image.
pub const MAX_RUBRIC_IMAGE_DIMENSION: u32 = 2048;

/// Validated raster payload for a visible PDF signature rubric image.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum RubricImageData {
    /// Validated JPEG stream (`components` is `1` for DeviceGray or `3` for DeviceRGB).
    Jpeg {
        /// Color component count (`1` = grayscale, `3` = RGB).
        components: u8,
        /// Raw JPEG bytes embedded with `/Filter /DCTDecode`.
        bytes: Vec<u8>,
    },
    /// Decoded 8-bit RGB raster pixels (`width * height * 3`) with optional 8-bit alpha mask.
    Rgb {
        /// Packed 8-bit RGB bytes (`width * height * 3`).
        rgb: Vec<u8>,
        /// Optional 8-bit alpha mask (`width * height`) embedded as `/SMask`.
        alpha: Option<Vec<u8>>,
    },
}

/// Validated raster image for a visible PDF signature mark (`signatureRubricImage`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RubricImage {
    /// Width in pixels (`1..=MAX_RUBRIC_IMAGE_DIMENSION`).
    pub width: u32,
    /// Height in pixels (`1..=MAX_RUBRIC_IMAGE_DIMENSION`).
    pub height: u32,
    /// Validated image payload.
    pub data: RubricImageData,
}

impl RubricImage {
    /// Check dimensions, pixel-buffer sizes, and format bounds.
    pub fn is_valid(&self) -> bool {
        if self.width == 0
            || self.height == 0
            || self.width > MAX_RUBRIC_IMAGE_DIMENSION
            || self.height > MAX_RUBRIC_IMAGE_DIMENSION
        {
            return false;
        }
        let Some(pixels) = (self.width as usize).checked_mul(self.height as usize) else {
            return false;
        };
        let Some(rgb_len) = pixels.checked_mul(3) else {
            return false;
        };
        match &self.data {
            RubricImageData::Jpeg { components, bytes } => {
                matches!(components, 1 | 3)
                    && !bytes.is_empty()
                    && bytes.len() <= MAX_RUBRIC_IMAGE_BYTES
                    && bytes.starts_with(&[0xFF, 0xD8])
            }
            RubricImageData::Rgb { rgb, alpha } => {
                rgb.len() == rgb_len && alpha.as_ref().is_none_or(|a| a.len() == pixels)
            }
        }
    }
}

/// Maximum UTF-8 byte length for signature policy identifiers, qualifiers, or descriptions.
pub const MAX_POLICY_TEXT_BYTES: usize = 512;

/// Maximum number of claimed signer roles per signature.
pub const MAX_CLAIMED_ROLES: usize = 8;

/// Maximum UTF-8 byte length for a single claimed signer role.
pub const MAX_CLAIMED_ROLE_BYTES: usize = 128;

/// Check whether a signature policy identifier, qualifier, or description is
/// nonempty, bounded, and free of control characters.
pub fn is_valid_policy_text(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_POLICY_TEXT_BYTES
        && !value.chars().any(char::is_control)
}

/// Check whether a claimed signer role is nonempty, bounded, and free of control characters.
pub fn is_valid_claimed_role(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_CLAIMED_ROLE_BYTES
        && !value.chars().any(char::is_control)
}

/// Check whether a string is a valid dotted ASN.1 Object Identifier (e.g. `2.16.724.1.3.1.1.2.1.9`).
pub fn is_valid_oid(value: &str) -> bool {
    let mut parts = value.split('.');
    let Some(first) = parts.next().and_then(|p| p.parse::<u32>().ok()) else {
        return false;
    };
    let Some(second) = parts.next().and_then(|p| p.parse::<u32>().ok()) else {
        return false;
    };
    if first > 2 || (first < 2 && second >= 40) {
        return false;
    }
    let mut count = 2usize;
    for part in parts {
        if part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|b| b.is_ascii_digit())
            || part.parse::<u64>().is_err()
        {
            return false;
        }
        count += 1;
        if count > 32 {
            return false;
        }
    }
    true
}

/// Digest algorithm used to represent a signature policy document's precomputed hash.
///
/// Separate from [`crate::DigestAlgorithm`]: signing digests remain SHA-256/384/512 only,
/// while official Spanish AGE 1.8/1.9 and FacturaE 3.1 policies publish SHA-1 policy hashes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PolicyDigestAlgorithm {
    /// SHA-1 (20 bytes) — used by official AGE 1.8/1.9 and FacturaE 3.1 policy digests.
    Sha1,
    /// SHA-256 (32 bytes).
    Sha256,
    /// SHA-384 (48 bytes).
    Sha384,
    /// SHA-512 (64 bytes).
    Sha512,
}

impl PolicyDigestAlgorithm {
    /// Expected byte length of the policy hash for this algorithm.
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// Explicit signature policy (ETSI EPES / AGE / FacturaE), embedded offline
/// without performing network fetches.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SignaturePolicy {
    /// Policy identifier: OID (`2.16.724...`), URN (`urn:oid:...`), or HTTP(S) URI (XAdES/FacturaE).
    pub identifier: String,
    /// Precomputed policy document digest bytes matching [`Self::hash_algorithm`].
    pub hash: Vec<u8>,
    /// Digest algorithm used to produce [`Self::hash`].
    pub hash_algorithm: PolicyDigestAlgorithm,
    /// Optional policy qualifier URL (`SPURI` / `id-spq-ets-uri`).
    pub qualifier: Option<String>,
    /// Optional human-readable policy description (emitted in XAdES `<xades:Description>`).
    pub description: Option<String>,
}

impl SignaturePolicy {
    /// Official Spanish AGE v1.9 signature policy (`expPolicy=FirmaAGE` / `FirmaAGE19`).
    pub fn age_19() -> Self {
        Self {
            identifier: "urn:oid:2.16.724.1.3.1.1.2.1.9".to_owned(),
            // SHA-1 Base64: G7roucf600+f03r/o0bAOQ6WAs0=
            hash: vec![
                0x1b, 0xba, 0xe8, 0xb9, 0xc7, 0xfa, 0xd3, 0x4f, 0x9f, 0xd3, 0x7a, 0xff, 0xa3, 0x46,
                0xc0, 0x39, 0x0e, 0x96, 0x02, 0xcd,
            ],
            hash_algorithm: PolicyDigestAlgorithm::Sha1,
            qualifier: Some(
                "https://sede.administracion.gob.es/politica_de_firma_anexo_1.pdf".to_owned(),
            ),
            description: Some(
                "Política de Firma Electrónica y de Certificados de la Administración General del Estado v1.9"
                    .to_owned(),
            ),
        }
    }

    /// Official Spanish AGE v1.8 signature policy (`expPolicy=FirmaAGE18`).
    pub fn age_18() -> Self {
        Self {
            identifier: "urn:oid:2.16.724.1.3.1.1.2.1.8".to_owned(),
            // SHA-1 Base64: 7SxX3erFuH31TvAw9LZ70N7p1vA=
            hash: vec![
                0xed, 0x2c, 0x57, 0xdd, 0xea, 0xc5, 0xb8, 0x7d, 0xf5, 0x4e, 0xf0, 0x30, 0xf4, 0xb6,
                0x7b, 0xd0, 0xde, 0xe9, 0xd6, 0xf0,
            ],
            hash_algorithm: PolicyDigestAlgorithm::Sha1,
            qualifier: Some(
                "http://administracionelectronica.gob.es/es/ctt/politicafirma/politica_firma_AGE_v1_8.pdf"
                    .to_owned(),
            ),
            description: Some(
                "Política de Firma Electrónica y de Certificados de la Administración General del Estado v1.8"
                    .to_owned(),
            ),
        }
    }

    /// Official Spanish FacturaE v3.1 signature policy (`format=FacturaE`).
    pub fn facturae_31() -> Self {
        const URL: &str = "http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf";
        Self {
            identifier: URL.to_owned(),
            // SHA-1 Base64: Ohixl6upD6av8N7pEvDABhEL6hM=
            hash: vec![
                0x3a, 0x18, 0xb1, 0x97, 0xab, 0xa9, 0x0f, 0xa6, 0xaf, 0xf0, 0xde, 0xe9, 0x12, 0xf0,
                0xc0, 0x06, 0x11, 0x0b, 0xea, 0x13,
            ],
            hash_algorithm: PolicyDigestAlgorithm::Sha1,
            qualifier: Some(URL.to_owned()),
            description: Some("Política de Firma FacturaE v3.1".to_owned()),
        }
    }

    /// Official Spanish FacturaE v3.0 signature policy (`expPolicy=FacturaE30`).
    pub fn facturae_30() -> Self {
        const URL: &str = "http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_0.pdf";
        Self {
            identifier: URL.to_owned(),
            // SHA-1 Base64: xmfh8D/Ec/hHeE1IB4zPd61zHIY=
            hash: vec![
                0xc6, 0x67, 0xe1, 0xf0, 0x3f, 0xc4, 0x73, 0xf8, 0x47, 0x78, 0x4d, 0x48, 0x07, 0x8c,
                0xcf, 0x77, 0xad, 0x73, 0x1c, 0x86,
            ],
            hash_algorithm: PolicyDigestAlgorithm::Sha1,
            qualifier: Some(URL.to_owned()),
            description: Some("Política de Firma FacturaE v3.0".to_owned()),
        }
    }

    /// Return the dotted OID when [`Self::identifier`] is a dotted OID or `urn:oid:` URN.
    pub fn oid(&self) -> Option<&str> {
        let candidate = self
            .identifier
            .strip_prefix("urn:oid:")
            .or_else(|| self.identifier.strip_prefix("URN:OID:"))
            .unwrap_or(&self.identifier);
        is_valid_oid(candidate).then_some(candidate)
    }

    /// Validate identifier, digest length, optional qualifier, and optional description.
    pub fn is_valid(&self) -> bool {
        is_valid_policy_text(&self.identifier)
            && self.hash.len() == self.hash_algorithm.digest_len()
            && self
                .qualifier
                .as_deref()
                .is_none_or(|q| is_valid_policy_text(q) && q.is_ascii())
            && self.description.as_deref().is_none_or(is_valid_policy_text)
    }
}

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
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ContentMode {
    /// Include an OCTET STRING, including for empty content.
    Attached,
    /// Omit eContent; verification requires the original document.
    Detached,
}

/// One visual placement of the signature on a specific PDF page.
#[derive(Clone, Copy, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SignaturePlacement {
    /// One-based page number.
    pub page: u32,
    /// Lower-left x/y and upper-right x/y, within the page MediaBox.
    pub rectangle: [f32; 4],
}

/// Relative placement of a hand-drawn signature when combined with text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum DrawingPosition {
    /// Place the drawing above the text lines.
    #[default]
    AboveText,
    /// Place the drawing on the left beside the text lines.
    BesideText,
}

/// Built-in PDF Type 1 font family for visible signature text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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

/// Maximum byte size of an embedded TrueType/OpenType font for visible PDF stamps.
pub const MAX_EMBEDDED_FONT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum configurable line count for visible PDF appearance text.
pub const MAX_APPEARANCE_LINES: u16 = 64;

/// Caller-supplied TrueType/OpenType font bytes for Unicode & PDF/A visible stamps.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct EmbeddedFontData {
    /// PostScript / display base name (ASCII printable, no spaces; sanitized on embed).
    pub name: String,
    /// Raw `.ttf` / `.otf` TrueType-outline font bytes.
    pub bytes: Vec<u8>,
}

impl EmbeddedFontData {
    /// Check basic size and name bounds before full font table parsing.
    pub fn is_valid(&self) -> bool {
        !self.name.trim().is_empty()
            && self.name.len() <= 64
            && !self.name.chars().any(char::is_control)
            && !self.bytes.is_empty()
            && self.bytes.len() <= MAX_EMBEDDED_FONT_BYTES
    }
}

/// Relative placement of an image/drawing with respect to visible signature text
/// (DSS `SignerTextPosition` / `ImageAndText` layout parity).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ImageTextLayout {
    /// Place the graphic above the text block.
    #[default]
    Above,
    /// Place the graphic below the text block.
    Below,
    /// Place the graphic on the left of the text block.
    Left,
    /// Place the graphic on the right of the text block.
    Right,
    /// Render the graphic behind the text block as a watermark.
    BehindWatermark,
}

/// Horizontal text alignment within the visible signature text box.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TextHorizontalAlign {
    /// Align lines flush left.
    #[default]
    Left,
    /// Center each line horizontally.
    Center,
    /// Align lines flush right.
    Right,
}

/// Vertical text alignment within the visible signature text box.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TextVerticalAlign {
    /// Align the text block near the top of the box.
    #[default]
    Top,
    /// Center the text block vertically.
    Middle,
    /// Align the text block near the bottom of the box.
    Bottom,
}

/// Image scaling mode within the visible signature graphic area
/// (DSS `ImageScaling` parity).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ImageScaling {
    /// Preserve aspect ratio and fit completely inside the target box.
    #[default]
    Fit,
    /// Stretch image independently in X and Y to fill the target box.
    Stretch,
    /// Preserve aspect ratio, fill the entire box, and center-crop overflow.
    ZoomAndCenter,
    /// Render at native 1:1 point scale centered inside the box (clipped to box).
    Center,
}

/// Visual layout styling for a PDF signature appearance box.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AppearanceStyle {
    /// How the freehand drawing is positioned relative to the text (used when
    /// [`Self::image_text_layout`] is `None`).
    pub drawing_position: DrawingPosition,
    /// Draw a border around the signature box.
    pub border: bool,
    /// PDF Standard 14 font family for visible signature text (ignored when
    /// `Appearance::embedded_font` is provided).
    pub font_family: AppearanceFont,
    /// PDF Standard 14 font style for visible signature text.
    pub font_style: AppearanceFontStyle,
    /// Optional maximum font size in points (`4..=72`); still clamped to fit the box.
    pub font_size: Option<u8>,
    /// Optional RGB text color (`layer2FontColor`, 0..=255 per channel); defaults to black.
    pub font_color: Option<[u8; 3]>,
    /// Counter-clockwise visual rotation in degrees relative to the displayed page
    /// (`0..360`, e.g. `0`, `90`, `180`, `270`, or arbitrary angles). Defaults to `0`.
    pub rotation: u16,
    /// Optional RGB background fill color (`0..=255` per channel); `None` is transparent.
    pub background_color: Option<[u8; 3]>,
    /// Optional RGB border color (`0..=255` per channel); defaults to mid-gray when `border` is true.
    pub border_color: Option<[u8; 3]>,
    /// Optional border width in tenths of a point (`1..=100`, e.g. `10` = `1.0 pt`).
    pub border_width_tenths: Option<u16>,
    /// Optional box opacity percentage (`1..=100`); `None` or `Some(100)` is fully opaque.
    pub opacity_percent: Option<u8>,
    /// Explicit image/graphic vs. text layout; overrides [`Self::drawing_position`] when set.
    pub image_text_layout: Option<ImageTextLayout>,
    /// Horizontal text alignment inside the text area.
    pub horizontal_align: TextHorizontalAlign,
    /// Vertical text alignment inside the text area.
    pub vertical_align: TextVerticalAlign,
    /// Image scaling mode inside the graphic area.
    pub image_scaling: ImageScaling,
    /// Optional maximum line count (`1..=64`); `None` preserves the default 8-line bound.
    pub max_lines: Option<u16>,
}

/// Deferred page selection for browser PAdES `signaturePage` / `signaturePages`
/// before the PDF's total page count is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PageTarget {
    /// One explicit 1-based page number.
    Page(u32),
    /// Page counted from the end (`1` = last page / `-1`, `2` = second-to-last / `-2`).
    FromEnd(u32),
    /// Inclusive range of 1-based page numbers (`start..=end`).
    Range(u32, u32),
    /// Every page in the document (`signaturePages=all`).
    All,
    /// Append a new blank page at the end of the PDF (`signaturePage=append` / `signaturePages=append`).
    Append,
}

/// Optional PDF signature appearance in page user-space coordinates.
#[derive(Clone, Debug, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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
    /// Optional validated raster rubric image (`signatureRubricImage`).
    pub rubric_image: Option<RubricImage>,
    /// Optional embedded TrueType/OpenType font for full Unicode rendering and PDF/A compliance.
    pub embedded_font: Option<EmbeddedFontData>,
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
            rubric_image: None,
            embedded_font: None,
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
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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

/// Signature operation kind (initial signature, parallel cosignature, or countersignature).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SignOperation {
    /// Initial signature over document bytes.
    #[default]
    Sign,
    /// Parallel cosignature over an already-signed container.
    Cosign,
    /// Countersignature over existing signature values (RFC 5652 §11.4 / ETSI EN 319 132-1).
    Countersign,
}

/// Which existing signatures a CAdES or XAdES countersignature covers (`target=leafs|tree`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CountersignTarget {
    /// Countersign only leaf signatures (signatures without existing countersignatures).
    #[default]
    Leafs,
    /// Countersign every signature node in the signature tree, including parents and nested countersignatures.
    Tree,
}

/// Standard ETSI commitment type indication (ETSI EN 319 122-1 §5.2.3 / EN 319 132-1 §5.2.6 / TS 119 182-1 §5.2.5).
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CommitmentType {
    /// Commitment type OID (e.g. `1.2.840.113549.1.9.16.6.1`) or ETSI URI.
    pub identifier: String,
    /// Optional human-readable description (used in XAdES/JAdES).
    pub description: Option<String>,
    /// Optional DER-encoded `CommitmentTypeQualifier` values (CAdES).
    pub qualifiers_der: Vec<Vec<u8>>,
}

impl CommitmentType {
    /// Proof of origin (`1.2.840.113549.1.9.16.6.1`).
    pub fn proof_of_origin() -> Self {
        Self::from_oid("1.2.840.113549.1.9.16.6.1", "Proof of origin")
    }

    /// Proof of receipt (`1.2.840.113549.1.9.16.6.2`).
    pub fn proof_of_receipt() -> Self {
        Self::from_oid("1.2.840.113549.1.9.16.6.2", "Proof of receipt")
    }

    /// Proof of delivery (`1.2.840.113549.1.9.16.6.3`).
    pub fn proof_of_delivery() -> Self {
        Self::from_oid("1.2.840.113549.1.9.16.6.3", "Proof of delivery")
    }

    /// Proof of sender (`1.2.840.113549.1.9.16.6.4`).
    pub fn proof_of_sender() -> Self {
        Self::from_oid("1.2.840.113549.1.9.16.6.4", "Proof of sender")
    }

    /// Proof of approval (`1.2.840.113549.1.9.16.6.5`).
    pub fn proof_of_approval() -> Self {
        Self::from_oid("1.2.840.113549.1.9.16.6.5", "Proof of approval")
    }

    /// Proof of creation (`1.2.840.113549.1.9.16.6.6`).
    pub fn proof_of_creation() -> Self {
        Self::from_oid("1.2.840.113549.1.9.16.6.6", "Proof of creation")
    }

    /// Custom commitment type OID or URI.
    pub fn custom(identifier: impl Into<String>, description: Option<String>) -> Self {
        Self {
            identifier: identifier.into(),
            description,
            qualifiers_der: Vec::new(),
        }
    }

    fn from_oid(oid: &str, desc: &str) -> Self {
        Self {
            identifier: oid.to_owned(),
            description: Some(desc.to_owned()),
            qualifiers_der: Vec::new(),
        }
    }

    /// Return the dotted OID when [`Self::identifier`] is a dotted OID or `urn:oid:` URN.
    pub fn oid(&self) -> Option<&str> {
        let candidate = self
            .identifier
            .strip_prefix("urn:oid:")
            .or_else(|| self.identifier.strip_prefix("URN:OID:"))
            .unwrap_or(&self.identifier);
        is_valid_oid(candidate).then_some(candidate)
    }

    /// Validate identifier and optional description bounds.
    pub fn is_valid(&self) -> bool {
        is_valid_policy_text(&self.identifier)
            && self.description.as_deref().is_none_or(is_valid_policy_text)
            && self.qualifiers_der.len() <= 8
            && self
                .qualifiers_der
                .iter()
                .all(|q| !q.is_empty() && q.len() <= 4096)
    }
}

/// ETSI `SPUserNotice` qualifier for a signature policy (RFC 5126 §5.8.1 / EN 319 122-1 §5.2.9).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SpUserNotice {
    /// Optional organization name (`NoticeReference.organization`).
    pub organization: Option<String>,
    /// Notice numbers paired with [`Self::organization`].
    pub notice_numbers: Vec<u32>,
    /// Optional explicit notice text (`explicitText`).
    pub explicit_text: Option<String>,
}

impl SpUserNotice {
    /// Validate that at least one notice field is present and bounded.
    pub fn is_valid(&self) -> bool {
        let has_ref = self.organization.is_some();
        let has_text = self.explicit_text.is_some();
        if !has_ref && !has_text {
            return false;
        }
        if has_ref && self.notice_numbers.is_empty() {
            return false;
        }
        if !has_ref && !self.notice_numbers.is_empty() {
            return false;
        }
        self.notice_numbers.len() <= 16
            && self
                .organization
                .as_deref()
                .is_none_or(is_valid_policy_text)
            && self
                .explicit_text
                .as_deref()
                .is_none_or(is_valid_policy_text)
    }
}

/// ETSI `SPDocSpecification` identifying the technical specification of a signature policy
/// (ETSI EN 319 122-1 §5.2.9 / EN 319 132-1 §5.2.9 / TS 119 182-1 §5.2.6).
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SpDocSpecification {
    /// Specification OID (`2.16...`) or URI.
    pub identifier: String,
    /// Optional human-readable description.
    pub description: Option<String>,
}

impl SpDocSpecification {
    /// Validate identifier and optional description bounds.
    pub fn is_valid(&self) -> bool {
        is_valid_policy_text(&self.identifier)
            && self.description.as_deref().is_none_or(is_valid_policy_text)
    }
}

/// CMS `SignerIdentifier` selection (RFC 5652 §5.3).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SignerIdentifierMode {
    /// Standard `IssuerAndSerialNumber` (`SignerInfo.version = 1`).
    #[default]
    IssuerAndSerialNumber,
    /// `SubjectKeyIdentifier` (`SignerInfo.version = 3`, `SignedData.version = 3`).
    SubjectKeyIdentifier,
}

/// CAdES `id-aa-ets-contentHints` (`1.2.840.113549.1.9.16.2.4`, RFC 2634 §5.2).
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CadesContentHints {
    /// Optional human-readable description of the signed content.
    pub content_description: Option<String>,
    /// Dotted OID of the inner content type (e.g. `1.2.840.113549.1.7.1` for `id-data`).
    pub content_type_oid: String,
}

impl CadesContentHints {
    /// Validate OID and optional description.
    pub fn is_valid(&self) -> bool {
        is_valid_oid(&self.content_type_oid)
            && self
                .content_description
                .as_deref()
                .is_none_or(is_valid_policy_text)
    }
}

/// CAdES signature options including optional EPES policy, claimed roles, production place, and operation kind.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CadesOptions {
    /// Whether signed content is embedded or detached.
    pub mode: ContentMode,
    /// Initial signature, parallel cosignature, or countersignature.
    pub operation: SignOperation,
    /// Target selection when [`Self::operation`] is [`SignOperation::Countersign`].
    pub countersign_target: CountersignTarget,
    /// Optional explicit signature policy (`id-aa-ets-sigPolicyId`).
    pub policy: Option<SignaturePolicy>,
    /// Optional claimed signer roles (`id-aa-ets-signerAttr`).
    pub claimed_roles: Vec<String>,
    /// Optional claimed signing production place (`id-aa-ets-signerLocation`).
    pub production_place: Option<SignatureProductionPlace>,
}

impl CadesOptions {
    /// Create CAdES options with the given content placement and no policy or roles.
    pub const fn new(mode: ContentMode) -> Self {
        Self {
            mode,
            operation: SignOperation::Sign,
            countersign_target: CountersignTarget::Leafs,
            policy: None,
            claimed_roles: Vec::new(),
            production_place: None,
        }
    }

    /// Attach an explicit ETSI signature policy (CAdES-EPES).
    pub fn with_policy(mut self, policy: SignaturePolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Append a claimed signer role (`id-aa-ets-signerAttr`).
    pub fn with_claimed_role(mut self, role: impl Into<String>) -> Self {
        self.claimed_roles.push(role.into());
        self
    }

    /// Set the claimed signing production place (`id-aa-ets-signerLocation`).
    pub fn with_production_place(mut self, place: SignatureProductionPlace) -> Self {
        self.production_place = Some(place);
        self
    }
}

impl From<ContentMode> for CadesOptions {
    fn from(mode: ContentMode) -> Self {
        Self::new(mode)
    }
}

/// ISO 32000-2 §12.8.2.2.2 PDF `/DocMDP` certification permission level (`/P`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum DocMdpPermission {
    /// `/P 1`: No changes to the document are permitted; any change invalidates the signature.
    NoChanges,
    /// `/P 2`: Permitted changes are filling in forms, instantiating page templates, and signing.
    FormFillAndSign,
    /// `/P 3`: Permitted changes are `/P 2` plus annotation creation, deletion, and modification.
    FormFillSignAndAnnotate,
}

impl DocMdpPermission {
    /// Numeric ISO 32000 `/TransformParams /P` value (`1`, `2`, or `3`).
    pub const fn pdf_p_value(self) -> i64 {
        match self {
            Self::NoChanges => 1,
            Self::FormFillAndSign => 2,
            Self::FormFillSignAndAnnotate => 3,
        }
    }

    /// Decode an ISO 32000 `/TransformParams /P` integer (`1`, `2`, or `3`).
    pub const fn from_pdf_p_value(p: i64) -> Option<Self> {
        match p {
            1 => Some(Self::NoChanges),
            2 => Some(Self::FormFillAndSign),
            3 => Some(Self::FormFillSignAndAnnotate),
            _ => None,
        }
    }
}

/// ISO 32000-1 §12.8.2.3 FieldMDP / `/SigFieldLock` action locking AcroForm fields after signing.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PdfFieldLock {
    /// `/Action /All`: lock all form fields in the PDF document.
    All,
    /// `/Action /Include`: lock only the specified form field names.
    Include(Vec<String>),
    /// `/Action /Exclude`: lock all form fields except the specified field names.
    Exclude(Vec<String>),
}

/// ETSI `SignaturePolicyStore` metadata for embedding inside a PAdES CMS unsigned attribute
/// (`id-aa-ets-sigPolicyStore`, `0.4.0.19122.1.3`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PdfPolicyStore {
    /// Policy technical specification OID (`SPDocSpecification.spDSpecOID`).
    pub sp_doc_spec_oid: String,
    /// Optional human-readable description.
    pub sp_doc_spec_description: Option<String>,
    /// Optional raw signature policy document bytes embedded in `sigPolDocSpecification`.
    pub policy_document: Option<Vec<u8>>,
    /// Optional local URI (`sigPolDocLocalURI`) when `policy_document` is omitted.
    pub local_uri: Option<String>,
}

/// PDF signature placement and optional dictionary metadata.
#[derive(Clone, Debug, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PdfOptions {
    /// `None` creates an invisible widget on the first page.
    pub appearance: Option<Appearance>,
    /// Deferred page targets (such as AutoFirma `signaturePage=-1` or
    /// `signaturePages=all`) resolved against the PDF's page count during review
    /// preparation or signing. Empty once resolved to concrete placements.
    pub deferred_pages: Vec<PageTarget>,
    /// Optional `/Name` entry in the PDF signature dictionary (signer display name).
    pub signer_name: Option<String>,
    /// Optional `/Prop_Build /App /Name` application identifier in the PDF signature dictionary.
    pub prop_build_app: Option<String>,
    /// Optional `/Reason` entry in the PDF signature dictionary.
    pub reason: Option<String>,
    /// Optional `/Location` entry in the PDF signature dictionary.
    pub location: Option<String>,
    /// Optional `/ContactInfo` entry in the PDF signature dictionary.
    pub contact_info: Option<String>,
    /// Optional explicit signature policy embedded in the detached CMS signature.
    pub policy: Option<SignaturePolicy>,
    /// Optional claimed signer roles embedded in the detached CMS signature.
    pub claimed_roles: Vec<String>,
    /// Optional ETSI commitment type indications embedded in the detached CMS signature.
    pub commitments: Vec<CommitmentType>,
    /// Optional claimed signing production place embedded in the detached CMS signature
    /// (`id-aa-ets-signerLocation`).
    pub production_place: Option<SignatureProductionPlace>,
    /// Optional ETSI `SignaturePolicyStore` embedded in the detached CMS signature's
    /// unsigned attributes (`id-aa-ets-sigPolicyStore`).
    pub policy_store: Option<PdfPolicyStore>,
    /// Optional existing empty `/FT /Sig` AcroForm field name (`signatureField`) to fill.
    pub signature_field: Option<String>,
    /// Append a new blank page at the end of the PDF for the signature placement (`signaturePage=append`).
    pub append_page: bool,
    /// Optional override for certified PDFs (`/DocMDP` `/P 2`/`/P 3`). `Some(false)` rejects
    /// certified PDFs; `/P 1` (no changes allowed) is always rejected unconditionally.
    pub allow_certified: Option<bool>,
    /// Optional ISO 32000 `/DocMDP` certification level to apply when creating the **first**
    /// signature in an unsigned PDF (`None` creates an ordinary approval signature).
    pub certification_level: Option<DocMdpPermission>,
    /// Optional ISO 32000 §12.8.2.3 `/FieldMDP` + `/Lock` dictionary locking form fields.
    pub field_lock: Option<PdfFieldLock>,
    /// Strictly opt-in legacy `/SubFilter /adbe.pkcs7.detached` instead of `ETSI.CAdES.detached`.
    /// Defaults to `false`.
    pub legacy_adbe_pkcs7_detached: bool,
    /// Optional explicit byte size reserved for the `/Contents` hexadecimal placeholder
    /// (`4096..=2_097_152`). Defaults to automatic sizing.
    pub reserved_contents_bytes: Option<usize>,
}

impl PdfOptions {
    /// Create default invisible PAdES options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the PDF `/Reason` metadata entry.
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Set the PDF `/Location` metadata entry.
    pub fn with_location(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }

    /// Attach a structured signature production place.
    pub fn with_production_place(mut self, place: SignatureProductionPlace) -> Self {
        self.production_place = Some(place);
        self
    }

    /// Set the PDF `/ContactInfo` metadata entry.
    pub fn with_contact_info(mut self, contact_info: impl Into<String>) -> Self {
        self.contact_info = Some(contact_info.into());
        self
    }

    /// Attach a visible signature [`Appearance`].
    pub fn with_appearance(mut self, appearance: Appearance) -> Self {
        self.appearance = Some(appearance);
        self
    }

    /// Attach an explicit ETSI signature policy (PAdES-EPES).
    pub fn with_policy(mut self, policy: SignaturePolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Apply an ISO 32000 `/DocMDP` certification permission level on the first signature.
    pub fn with_certification(mut self, level: DocMdpPermission) -> Self {
        self.certification_level = Some(level);
        self
    }

    /// Apply an ISO 32000 §12.8.2.3 `/FieldMDP` form-field lock action.
    pub fn with_field_lock(mut self, lock: PdfFieldLock) -> Self {
        self.field_lock = Some(lock);
        self
    }

    /// Append a claimed signer role.
    pub fn with_claimed_role(mut self, role: impl Into<String>) -> Self {
        self.claimed_roles.push(role.into());
        self
    }
}

/// Placement of content relative to an XML Signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum XmlMode {
    /// Insert into UTF-8 XML; sign canonical XML without comments.
    Enveloped,
    /// Embed exact bytes in a base64 ds:Object inside the signature.
    Enveloping,
    /// Embed exact bytes outside the signature in the same output document.
    /// AutoFirma's internally detached form, not an external URI.
    Detached,
}

/// Optional claimed signing location (`<xades:SignatureProductionPlace>` per ETSI EN 319 132-1).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SignatureProductionPlace {
    /// City (`<xades:City>`).
    pub city: Option<String>,
    /// State or province (`<xades:StateOrProvince>`).
    pub state_or_province: Option<String>,
    /// Postal code (`<xades:PostalCode>`).
    pub postal_code: Option<String>,
    /// Country name (`<xades:CountryName>`).
    pub country_name: Option<String>,
}

impl SignatureProductionPlace {
    /// Maximum length in Unicode scalar values for each production-place field.
    pub const MAX_FIELD_CHARS: usize = 128;

    /// Returns `true` when all location fields are absent or blank.
    pub fn is_empty(&self) -> bool {
        [
            &self.city,
            &self.state_or_province,
            &self.postal_code,
            &self.country_name,
        ]
        .into_iter()
        .all(|field| field.as_deref().is_none_or(|v| v.trim().is_empty()))
    }

    /// Validate that every present field is non-empty, free of control characters,
    /// and within [`Self::MAX_FIELD_CHARS`].
    pub fn is_valid(&self) -> bool {
        [
            &self.city,
            &self.state_or_province,
            &self.postal_code,
            &self.country_name,
        ]
        .into_iter()
        .all(|field| match field.as_deref() {
            None => true,
            Some(value) => {
                let trimmed = value.trim();
                !trimmed.is_empty()
                    && trimmed.chars().count() <= Self::MAX_FIELD_CHARS
                    && !trimmed.chars().any(char::is_control)
            }
        })
    }
}

/// XAdES signature options including optional EPES policy, claimed roles, and FacturaE metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct XadesOptions {
    /// Placement of signed content relative to the XML signature.
    pub mode: XmlMode,
    /// Signing operation (`Sign`, enveloped `Cosign`, or `Countersign`).
    pub operation: SignOperation,
    /// Target selection when [`Self::operation`] is [`SignOperation::Countersign`].
    pub countersign_target: CountersignTarget,
    /// Optional explicit signature policy (`<xades:SignaturePolicyIdentifier>`).
    pub policy: Option<SignaturePolicy>,
    /// Optional claimed signer roles (`<xades:SignerRole><xades:ClaimedRoles>`).
    pub claimed_roles: Vec<String>,
    /// Optional claimed signing production place (`<xades:SignatureProductionPlace>`).
    pub production_place: Option<SignatureProductionPlace>,
    /// Emit FacturaE `<xades:DataObjectFormat>` metadata (`Description` + `ObjectIdentifier`)
    /// and signed `<ds:KeyInfo>` + `<ds:KeyValue>` for FACE parity.
    pub facturae: bool,
}

impl XadesOptions {
    /// Create XAdES options with the given XML mode and no policy or FacturaE metadata.
    pub const fn new(mode: XmlMode) -> Self {
        Self {
            mode,
            operation: SignOperation::Sign,
            countersign_target: CountersignTarget::Leafs,
            policy: None,
            claimed_roles: Vec::new(),
            production_place: None,
            facturae: false,
        }
    }

    /// Create default Spanish FacturaE 3.1 enveloped XAdES-EPES options (`emisor` role).
    pub fn facturae() -> Self {
        Self {
            mode: XmlMode::Enveloped,
            operation: SignOperation::Sign,
            countersign_target: CountersignTarget::Leafs,
            policy: Some(SignaturePolicy::facturae_31()),
            claimed_roles: vec!["emisor".to_owned()],
            production_place: None,
            facturae: true,
        }
    }

    /// Attach an explicit ETSI signature policy (XAdES-EPES).
    pub fn with_policy(mut self, policy: SignaturePolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Append a claimed signer role.
    pub fn with_claimed_role(mut self, role: impl Into<String>) -> Self {
        self.claimed_roles.push(role.into());
        self
    }

    /// Set the claimed signing production place.
    pub fn with_production_place(mut self, place: SignatureProductionPlace) -> Self {
        self.production_place = Some(place);
        self
    }
}

impl From<XmlMode> for XadesOptions {
    fn from(mode: XmlMode) -> Self {
        Self::new(mode)
    }
}

/// ETSI EN 319 162-1 ASiC container profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AsicContainerKind {
    /// Simple ASiC-S (`.asics`) for one root-level file.
    Simple,
    /// Extended ASiC-E (`.asice`) with `ASiCManifest` / multi-file support.
    Extended,
}

/// Signature syntax embedded inside an ASiC container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AsicSignatureFormat {
    /// Detached CAdES CMS signature (`META-INF/signature*.p7s`).
    Cades,
    /// Detached XAdES XML signature (`META-INF/signatures*.xml`).
    Xades,
}

/// Complete ASiC-S / ASiC-E signing options bound to a document review.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AsicFormatOptions {
    /// Simple (`.asics`) or Extended (`.asice`) container.
    pub kind: AsicContainerKind,
    /// Embedded CAdES or XAdES signature syntax.
    pub signature_format: AsicSignatureFormat,
    /// Optional explicit signature policy (EPES).
    pub policy: Option<SignaturePolicy>,
    /// Optional claimed signer roles.
    pub claimed_roles: Vec<String>,
}

impl AsicFormatOptions {
    /// Construct ASiC options with no policy or claimed roles.
    pub const fn new(kind: AsicContainerKind, signature_format: AsicSignatureFormat) -> Self {
        Self {
            kind,
            signature_format,
            policy: None,
            claimed_roles: Vec::new(),
        }
    }

    /// Attach an explicit ETSI signature policy.
    pub fn with_policy(mut self, policy: SignaturePolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Append a claimed signer role.
    pub fn with_claimed_role(mut self, role: impl Into<String>) -> Self {
        self.claimed_roles.push(role.into());
        self
    }
}

/// RFC 7515 / ETSI TS 119 182-1 JAdES serialization layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum JadesSerialization {
    /// JWS Compact Serialization (`<protected>.<payload>.<signature>`).
    Compact,
    /// JWS Flattened JSON Serialization (RFC 7515 §7.2.2; single signature, supports `etsiU`).
    FlattenedJson,
    /// JWS General JSON Serialization (RFC 7515 §7.2.1; multi-signature `"signatures"` array).
    GeneralJson,
}

/// Complete JAdES signing options bound to a document review.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct JadesFormatOptions {
    /// Compact JWS or Flattened JSON JWS serialization.
    pub serialization: JadesSerialization,
    /// When `true`, produce a detached JAdES signature (payload omitted per RFC 7515 Appendix F).
    #[cfg_attr(feature = "serde", serde(default))]
    pub detached: bool,
    /// Optional JWS `cty` content type (e.g. `"application/json"`).
    pub content_type: Option<String>,
    /// Optional explicit signature policy (`sigPId`).
    pub policy: Option<SignaturePolicy>,
    /// Optional claimed signing production place (`sigPl`).
    pub production_place: Option<SignatureProductionPlace>,
}

impl JadesFormatOptions {
    /// Construct JAdES options with the chosen serialization and no optional claims.
    pub const fn new(serialization: JadesSerialization) -> Self {
        Self {
            serialization,
            detached: false,
            content_type: None,
            policy: None,
            production_place: None,
        }
    }

    /// Enable or disable detached payload mode (RFC 7515 Appendix F).
    pub const fn with_detached(mut self, detached: bool) -> Self {
        self.detached = detached;
        self
    }

    /// Set the JWS `cty` content type header.
    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    /// Attach an explicit ETSI signature policy (`sigPId`).
    pub fn with_policy(mut self, policy: SignaturePolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Set the claimed signing production place (`sigPl`).
    pub fn with_production_place(mut self, place: SignatureProductionPlace) -> Self {
        self.production_place = Some(place);
        self
    }
}

/// ETSI TS 119 152-1 CB-AdES (COSE/CBOR) format options bound to a document review.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CbadesFormatOptions {
    /// When `true`, omits the payload from `COSE_Sign1` (`payload = null`) for detached signing.
    pub detached: bool,
    /// Optional COSE `content type` (label 3) media type string.
    pub content_type: Option<String>,
    /// Optional explicit ETSI signature policy (`sigPId`, label 266).
    pub policy: Option<SignaturePolicy>,
    /// Optional claimed signing production place (`sigPl`, label 263).
    pub production_place: Option<SignatureProductionPlace>,
}

impl CbadesFormatOptions {
    /// Construct CB-AdES options with the chosen attached/detached mode.
    pub const fn new(detached: bool) -> Self {
        Self {
            detached,
            content_type: None,
            policy: None,
            production_place: None,
        }
    }

    /// Set the COSE `content type` header (label 3).
    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    /// Attach an explicit ETSI signature policy (`sigPId`, label 266).
    pub fn with_policy(mut self, policy: SignaturePolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Set the claimed signing production place (`sigPl`, label 263).
    pub fn with_production_place(mut self, place: SignatureProductionPlace) -> Self {
        self.production_place = Some(place);
        self
    }
}

/// Complete format choices bound to an immutable document review.
// Held once per document; keeping PdfOptions unboxed avoids indirection at call sites.
#[allow(clippy::large_enum_variant)]
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Format {
    /// CMS/CAdES content placement and optional policy/roles.
    Cades(CadesOptions),
    /// Incremental PDF signature with optional visible placements and policy/roles.
    Pades(PdfOptions),
    /// XML signature with fixed local references, transforms, and optional policy/roles/FacturaE metadata.
    Xades(XadesOptions),
    /// ETSI EN 319 162-1 ASiC-S or ASiC-E signature container.
    Asic(AsicFormatOptions),
    /// ETSI TS 119 182-1 JAdES-B-B / JAdES-B-T signature.
    Jades(JadesFormatOptions),
    /// ETSI TS 119 152-1 CB-AdES (CBOR/COSE) signature.
    Cbades(CbadesFormatOptions),
}

impl From<ContentMode> for Format {
    fn from(mode: ContentMode) -> Self {
        Self::Cades(CadesOptions::new(mode))
    }
}

impl From<XmlMode> for Format {
    fn from(mode: XmlMode) -> Self {
        Self::Xades(XadesOptions::new(mode))
    }
}

impl From<CadesOptions> for Format {
    fn from(options: CadesOptions) -> Self {
        Self::Cades(options)
    }
}

impl From<PdfOptions> for Format {
    fn from(options: PdfOptions) -> Self {
        Self::Pades(options)
    }
}

impl From<XadesOptions> for Format {
    fn from(options: XadesOptions) -> Self {
        Self::Xades(options)
    }
}

impl From<AsicFormatOptions> for Format {
    fn from(options: AsicFormatOptions) -> Self {
        Self::Asic(options)
    }
}

impl From<JadesFormatOptions> for Format {
    fn from(options: JadesFormatOptions) -> Self {
        Self::Jades(options)
    }
}

impl From<CbadesFormatOptions> for Format {
    fn from(options: CbadesFormatOptions) -> Self {
        Self::Cbades(options)
    }
}

impl Format {
    /// Construct a default PAdES (PDF) format.
    pub fn pades() -> Self {
        Self::Pades(PdfOptions::default())
    }

    /// Construct a Spanish FacturaE XAdES enveloped format.
    pub fn facturae() -> Self {
        Self::Xades(XadesOptions::facturae())
    }

    /// Construct a plain CAdES format with no policy or claimed roles.
    pub const fn cades(mode: ContentMode) -> Self {
        Self::Cades(CadesOptions::new(mode))
    }

    /// Construct a plain XAdES format with no policy, claimed roles, or FacturaE metadata.
    pub const fn xades(mode: XmlMode) -> Self {
        Self::Xades(XadesOptions::new(mode))
    }

    /// Construct an ASiC-S or ASiC-E container format.
    pub const fn asic(kind: AsicContainerKind, signature_format: AsicSignatureFormat) -> Self {
        Self::Asic(AsicFormatOptions::new(kind, signature_format))
    }

    /// Construct a JAdES signature format.
    pub const fn jades(serialization: JadesSerialization) -> Self {
        Self::Jades(JadesFormatOptions::new(serialization))
    }

    /// Construct a detached JAdES signature format (RFC 7515 Appendix F).
    pub const fn jades_detached(serialization: JadesSerialization) -> Self {
        Self::Jades(JadesFormatOptions::new(serialization).with_detached(true))
    }

    /// Construct a CB-AdES (COSE/CBOR) signature format.
    pub const fn cbades(detached: bool) -> Self {
        Self::Cbades(CbadesFormatOptions::new(detached))
    }

    /// Active signature policy, if any.
    pub fn policy(&self) -> Option<&SignaturePolicy> {
        match self {
            Self::Cades(options) => options.policy.as_ref(),
            Self::Pades(options) => options.policy.as_ref(),
            Self::Xades(options) => options.policy.as_ref(),
            Self::Asic(options) => options.policy.as_ref(),
            Self::Jades(options) => options.policy.as_ref(),
            Self::Cbades(options) => options.policy.as_ref(),
        }
    }

    /// Claimed signer roles, if any.
    pub fn claimed_roles(&self) -> &[String] {
        match self {
            Self::Cades(options) => &options.claimed_roles,
            Self::Pades(options) => &options.claimed_roles,
            Self::Xades(options) => &options.claimed_roles,
            Self::Asic(options) => &options.claimed_roles,
            Self::Jades(_) | Self::Cbades(_) => &[],
        }
    }

    /// Claimed signing production place across CAdES, PAdES, XAdES, JAdES, and CB-AdES, if any.
    pub fn production_place(&self) -> Option<&SignatureProductionPlace> {
        match self {
            Self::Cades(options) => options.production_place.as_ref().filter(|p| !p.is_empty()),
            Self::Pades(options) => options.production_place.as_ref().filter(|p| !p.is_empty()),
            Self::Xades(options) => options.production_place.as_ref().filter(|p| !p.is_empty()),
            Self::Jades(options) => options.production_place.as_ref().filter(|p| !p.is_empty()),
            Self::Cbades(options) => options.production_place.as_ref().filter(|p| !p.is_empty()),
            Self::Asic(_) => None,
        }
    }

    /// Display label for the format and content placement.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Cades(options) => match options.operation {
                SignOperation::Cosign => "CAdES (cosign)",
                SignOperation::Countersign => "CAdES (countersign)",
                SignOperation::Sign => match options.mode {
                    ContentMode::Attached => "CAdES (attached)",
                    ContentMode::Detached => "CAdES (detached)",
                },
            },
            Self::Pades(_) => "PAdES",
            Self::Xades(options) if options.operation == SignOperation::Cosign => {
                if options.facturae {
                    "FacturaE (cosign)"
                } else {
                    "XAdES (cosign)"
                }
            }
            Self::Xades(options) if options.operation == SignOperation::Countersign => {
                "XAdES (countersign)"
            }
            Self::Xades(options) if options.facturae => "FacturaE (XAdES)",
            Self::Xades(options) => match options.mode {
                XmlMode::Enveloped => "XAdES (enveloped)",
                XmlMode::Enveloping => "XAdES (enveloping)",
                XmlMode::Detached => "XAdES (internally detached)",
            },
            Self::Asic(options) => match (options.kind, options.signature_format) {
                (AsicContainerKind::Simple, AsicSignatureFormat::Cades) => "ASiC-S (CAdES)",
                (AsicContainerKind::Simple, AsicSignatureFormat::Xades) => "ASiC-S (XAdES)",
                (AsicContainerKind::Extended, AsicSignatureFormat::Cades) => "ASiC-E (CAdES)",
                (AsicContainerKind::Extended, AsicSignatureFormat::Xades) => "ASiC-E (XAdES)",
            },
            Self::Jades(options) => match (options.serialization, options.detached) {
                (JadesSerialization::FlattenedJson, false) => "JAdES (JSON)",
                (JadesSerialization::FlattenedJson, true) => "JAdES (JSON, detached)",
                (JadesSerialization::GeneralJson, false) => "JAdES (General JSON)",
                (JadesSerialization::GeneralJson, true) => "JAdES (General JSON, detached)",
                (JadesSerialization::Compact, false) => "JAdES (Compact)",
                (JadesSerialization::Compact, true) => "JAdES (Compact, detached)",
            },
            Self::Cbades(options) => {
                if options.detached {
                    "CB-AdES (detached)"
                } else {
                    "CB-AdES (attached)"
                }
            }
        }
    }
    /// Suggested output extension, without a leading dot.
    pub fn extension(&self) -> &'static str {
        match self {
            Self::Cades(_) => "csig",
            Self::Pades(_) => "pdf",
            Self::Xades(_) => "xsig",
            Self::Asic(options) => match options.kind {
                AsicContainerKind::Simple => "asics",
                AsicContainerKind::Extended => "asice",
            },
            Self::Jades(options) => match options.serialization {
                JadesSerialization::FlattenedJson | JadesSerialization::GeneralJson => "json",
                JadesSerialization::Compact => "jws",
            },
            Self::Cbades(_) => "cose",
        }
    }
}

/// Suggest a safe output filename derived from a source document name/path and
/// signature format extension (sanitizing path separators, control characters,
/// and Windows-reserved filename characters).
pub fn signed_filename(document: &str, extension: &str) -> String {
    let name = document.rsplit(['/', '\\']).next().unwrap_or_default();
    let stem = std::path::Path::new(name)
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default()
        .trim_matches(['.', ' ']);
    let sanitized: String = stem
        .chars()
        .filter(|character| !character.is_control())
        .map(|character| match character {
            '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            other => other,
        })
        .take(48)
        .collect();
    let stem = if sanitized.is_empty() {
        "document"
    } else {
        &sanitized
    };
    format!("{stem}-signed.{extension}")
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
            rubric_image: None,
            embedded_font: None,
            style: AppearanceStyle::default(),
        };
        assert_eq!(appearance.primary_page(), Some(3));
        assert_eq!(appearance.page_numbers(), vec![1, 3]);
    }
}
