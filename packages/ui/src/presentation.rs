use firmica_signing::SignatureAlgorithm;

/// Choose the Spanish or English label for the current view.
pub fn tr(spanish: bool, es: &'static str, en: &'static str) -> &'static str {
    if spanish {
        es
    } else {
        en
    }
}

/// Display label for a review's selected signature algorithm.
pub fn algorithm_name(algorithm: SignatureAlgorithm) -> &'static str {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256 => "RSA PKCS#1 v1.5 / SHA-256",
        SignatureAlgorithm::RsaPkcs1v15Sha384 => "RSA PKCS#1 v1.5 / SHA-384",
        SignatureAlgorithm::RsaPkcs1v15Sha512 => "RSA PKCS#1 v1.5 / SHA-512",
        SignatureAlgorithm::RsaPssSha256 => "RSA-PSS / SHA-256",
        SignatureAlgorithm::RsaPssSha384 => "RSA-PSS / SHA-384",
        SignatureAlgorithm::RsaPssSha512 => "RSA-PSS / SHA-512",
        SignatureAlgorithm::EcdsaP256Sha256 => "ECDSA P-256 / SHA-256",
        SignatureAlgorithm::EcdsaP384Sha384 => "ECDSA P-384 / SHA-384",
        SignatureAlgorithm::EcdsaP521Sha512 => "ECDSA P-521 / SHA-512",
        SignatureAlgorithm::Ed25519 => "Ed25519 (PureEdDSA)",
    }
}

/// Display digest or certificate bytes in lowercase hexadecimal.
pub fn hex_lower(bytes: &[u8]) -> String {
    hex(bytes, b"0123456789abcdef")
}

/// Display digest or certificate bytes in uppercase hexadecimal.
pub fn hex_upper(bytes: &[u8]) -> String {
    hex(bytes, b"0123456789ABCDEF")
}

fn hex(bytes: &[u8], digits: &[u8; 16]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(char::from(digits[usize::from(byte >> 4)]));
        output.push(char::from(digits[usize::from(byte & 0x0f)]));
    }
    output
}

/// Format a byte length into a concise human-readable label.
pub fn format_bytes(bytes: usize) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if (bytes as f64) < MIB {
        format!("{:.1} KB", bytes as f64 / KIB)
    } else {
        format!("{:.2} MB", bytes as f64 / MIB)
    }
}

/// Suggest an output filename derived from the source basename and format extension.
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
    fn suggests_a_bounded_leaf_name_for_the_chosen_format() {
        assert_eq!(
            signed_filename("Directory/Contrato.pdf", "pdf"),
            "Contrato-signed.pdf"
        );
        assert_eq!(
            signed_filename(r"C:\Documents\autorización.txt", "csig"),
            "autorización-signed.csig"
        );
        assert_eq!(
            signed_filename("document:a.xml", "xsig"),
            "document_a-signed.xsig"
        );
        assert!(signed_filename(&"💡".repeat(200), "pdf").len() < 255);
    }
}
