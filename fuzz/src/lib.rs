//! Shared parser entry points for the checked-in corpus and the LibFuzzer targets.
use base64::{engine::general_purpose::URL_SAFE, Engine};
use firmica_protocol::{
    mobile::MobileInvocation, parse_query, signing::SignRequest, Operation, ProtocolRequest,
};

const MAX_INPUT: usize = 64 * 1024;

fn text(input: &[u8]) -> Option<&str> {
    if input.len() > MAX_INPUT {
        return None;
    }
    std::str::from_utf8(input).ok()
}

/// Parses native signing invocations, encoded queries and mobile retrieval responses.
pub fn uri_query(input: &[u8]) -> bool {
    if input.len() > MAX_INPUT {
        return false;
    }
    if let Some(body) = input.strip_prefix(b"\0") {
        return MobileInvocation::parse(include_str!("../corpus/uri_query/mobile"))
            .is_ok_and(|invocation| invocation.decode_retrieved(body).is_ok());
    }
    let Some(input) = text(input) else {
        return false;
    };
    match ProtocolRequest::parse(input) {
        Ok(request) if request.parameter("jvc").is_some() => {
            MobileInvocation::decode(request).is_ok()
        }
        Ok(request) if request.operation == Operation::Sign => {
            SignRequest::decode(&request).is_ok()
        }
        Ok(_) => true,
        Err(_) => parse_query(input).is_ok(),
    }
}

/// Runs the Java properties decoder and each signing format's property validation.
pub fn signing_properties(input: &[u8]) -> bool {
    if input.len() > 4096 {
        return false;
    }
    let properties = URL_SAFE.encode(input);
    let mut accepted = false;
    for format in ["CAdES", "PAdES", "XAdES"] {
        let uri = format!(
            "afirma://sign?ver=4&format={format}&algorithm=SHA256withRSA&dat=AA==&properties={properties}"
        );
        if let Ok(request) = ProtocolRequest::parse(&uri) {
            accepted |= SignRequest::decode(&request).is_ok();
        }
    }
    accepted
}

/// Parses a WebSocket text message using a synthetic session.
pub fn websocket(input: &[u8]) -> bool {
    text(input).is_some_and(firmica_transport::fuzzing::authenticates_message)
}

/// Decodes a worker IPC frame in memory.
pub fn worker_ipc(input: &[u8]) -> bool {
    firmica_key_worker::fuzzing::accepts_frame(input)
}

/// Checks the structure of a PDF before signing.
pub fn pdf_preflight(input: &[u8]) -> bool {
    input.len() <= MAX_INPUT && firmica_pades::preflight(input, &Default::default()).is_ok()
}

/// Checks enveloped XML input before signing.
pub fn xml_preflight(input: &[u8]) -> bool {
    input.len() <= MAX_INPUT
        && firmica_xades::preflight(input, firmica_xades::XmlMode::Enveloped).is_ok()
}

/// Parses and verifies ASiC-S / ASiC-E ZIP containers and their embedded manifests/signatures.
pub fn asic_container(input: &[u8]) -> bool {
    input.len() <= MAX_INPUT && firmica_asic::verify(input).is_ok()
}

/// Parses and verifies JAdES compact and JSON JWS signatures.
pub fn jades_signature(input: &[u8]) -> bool {
    input.len() <= MAX_INPUT && firmica_jades::verify(input).is_ok()
}

/// Exercises PAdES signature verification, `/DSS` LTV inspection, and Shadow-Attack classification.
pub fn pades_verify(input: &[u8]) -> bool {
    if input.len() > MAX_INPUT {
        return false;
    }
    let verified = firmica_pades::verify(input).is_ok();
    let dss = firmica_pades::inspect_dss(input).is_ok();
    let _ = firmica_pades::audit_pdfa(input);
    verified && dss
}

/// Parses and verifies CB-AdES COSE_Sign1 / COSE_Sign CBOR signatures.
pub fn cbades_signature(input: &[u8]) -> bool {
    input.len() <= MAX_INPUT && firmica_cbades::verify(input).is_ok()
}

/// Parses ETSI TS 119 602 JSON or XML Lists of Trusted Entities (LoTE / LoLoTE).
pub fn lote_document(input: &[u8]) -> bool {
    input.len() <= MAX_INPUT && firmica_validation::parse_lote(input).is_ok()
}

/// Parses and verifies RFC 9901 SD-JWT VC presentations and disclosures.
pub fn sd_jwt_vc(input: &[u8]) -> bool {
    text(input).is_some_and(|s| firmica_eaa::verify_sd_jwt(s, None, None, None).is_ok())
}

/// Parses and verifies ISO/IEC 18013-5 CBOR mdoc / DeviceResponse credentials.
pub fn mdoc_document(input: &[u8]) -> bool {
    input.len() <= MAX_INPUT && firmica_eaa::verify_mdoc(input, None, None).is_ok()
}

/// Decodes and verifies IETF Token Status Lists (JWT and CWT) with zip-bomb bounds.
pub fn status_list(input: &[u8]) -> bool {
    input.len() <= MAX_INPUT && firmica_eaa::verify_status_list(input, None).is_ok()
}

/// Parses Spanish DNIe PKCS#15 directory files (`EF.ODF`, `EF.CDF`, `EF.PrKDF`) and 8-byte-header zlib certs.
pub fn dnie_pkcs15(input: &[u8]) -> bool {
    input.len() <= MAX_INPUT && firmica_dnie::fuzzing::pkcs15_files(input)
}

/// Parses PACE `EF.CardAccess` `SecurityInfos`, `0x7C` Dynamic Auth Data, and AES-CMAC SM responses.
pub fn dnie_pace(input: &[u8]) -> bool {
    input.len() <= MAX_INPUT && firmica_dnie::fuzzing::pace_parsers(input)
}

/// Parses CEN CWA-14890 `7F21` CVCs, ISO 9796-2 blocks, ISO 7816-4 padding, and Retail-MAC SM responses.
pub fn dnie_cwa14890(input: &[u8]) -> bool {
    input.len() <= MAX_INPUT && firmica_dnie::fuzzing::cwa14890_parsers(input)
}

/// Audits arbitrary PDF bytes for PDF/A-1/2/3/4 conformance without panics or unbounded memory growth.
pub fn pdfa_audit(input: &[u8]) -> bool {
    input.len() <= MAX_INPUT && firmica_pades::audit_pdfa(input).is_ok()
}

/// Parses remote JSON/XML triphase batch URIs (`afirma://batch`) and server `PresignBatch` / `TriphaseData` payloads.
pub fn triphase_batch(input: &[u8]) -> bool {
    if input.len() > MAX_INPUT {
        return false;
    }
    let resp_ok = firmica_net::triphase::fuzzing::parse_triphase_responses(input);
    let uri_ok = text(input)
        .and_then(|s| ProtocolRequest::parse_websocket(s).ok())
        .is_some_and(|req| firmica_protocol::signing::BatchRequest::decode(&req).is_ok());
    resp_ok || uri_ok
}
