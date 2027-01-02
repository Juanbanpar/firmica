//! Bounded parser entry points exposed only under the `fuzzing` Cargo feature.

#[cfg(feature = "cwa14890")]
use crate::cwa14890::{iso7816_unpad8, recover_cvc_rsa_key, strip_cvc_outer, CwaSecureChannel};
use crate::{
    pace::{extract_7c_tag, parse_ef_card_access_info, PaceSecureChannel},
    pkcs15::{maybe_decompress_dnie_cert, parse_cdf, parse_odf, parse_prkdf},
};

/// Fuzz PKCS#15 directory files (`EF.ODF`, `EF.CDF`, `EF.PrKDF`) and 8-byte-header DNIe zlib decompression.
pub fn pkcs15_files(input: &[u8]) -> bool {
    let odf = parse_odf(input);
    let prk = parse_prkdf(input);
    let cdf = parse_cdf(input);
    let _ = maybe_decompress_dnie_cert(input);
    odf.prkdf.is_some() || odf.cdf.is_some() || !prk.is_empty() || !cdf.is_empty()
}

/// Fuzz PACE `EF.CardAccess` parsing, `0x7C` Dynamic Authentication Data extraction, and SM response unwrapping.
pub fn pace_parsers(input: &[u8]) -> bool {
    let info = parse_ef_card_access_info(input);
    let tag80 = extract_7c_tag(input, 0x80).is_ok();
    let tag82 = extract_7c_tag(input, 0x82).is_ok();
    let mut sm = PaceSecureChannel::from_keys([0x11; 16], [0x22; 16], 1);
    let unwrapped = sm.unwrap_sm_response_body(input).is_ok();
    info.is_some() || tag80 || tag82 || unwrapped
}

/// Fuzz CEN CWA-14890 CVC unwrapping, ISO 9796-2 verification, ISO 7816-4 padding, and SM response unwrapping.
#[cfg(feature = "cwa14890")]
pub fn cwa14890_parsers(input: &[u8]) -> bool {
    let stripped = strip_cvc_outer(input).is_ok();
    let _ = iso7816_unpad8(input);
    let _ = recover_cvc_rsa_key(input, &[0xFF; 128], &[0x01, 0x00, 0x01]);
    let mut sm = CwaSecureChannel::from_keys([0x11; 16], [0x22; 16], 1);
    let unwrapped = sm.unwrap_response(input).is_ok();
    stripped && unwrapped
}
