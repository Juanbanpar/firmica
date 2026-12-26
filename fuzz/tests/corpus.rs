use firmica_fuzz::*;

#[test]
fn invocation_and_query_corpus() {
    assert!(uri_query(include_bytes!("../corpus/uri_query/invocation")));
    assert!(uri_query(include_bytes!("../corpus/uri_query/query")));
    for input in [
        &include_bytes!("../corpus/uri_query/store")[..],
        include_bytes!("../corpus/uri_query/mobile"),
        include_bytes!("../corpus/uri_query/mobile-retrieval"),
    ] {
        assert!(uri_query(input));
    }
    assert!(!uri_query(include_bytes!("../corpus/uri_query/duplicate")));
}

#[test]
fn signing_property_corpus() {
    assert!(signing_properties(include_bytes!(
        "../corpus/signing_properties/mode"
    )));
    assert!(signing_properties(include_bytes!(
        "../corpus/signing_properties/appearance"
    )));
    assert!(!signing_properties(include_bytes!(
        "../corpus/signing_properties/duplicate"
    )));
}

#[test]
fn websocket_text_corpus() {
    assert!(websocket(include_bytes!("../corpus/websocket/echo")));
    assert!(websocket(include_bytes!("../corpus/websocket/poll")));
    assert!(websocket(include_bytes!("../corpus/websocket/sign")));
    assert!(!websocket(include_bytes!("../corpus/websocket/duplicate")));
}

#[test]
fn worker_ipc_corpus() {
    assert!(!worker_ipc(include_bytes!("../corpus/worker_ipc/import")));
    assert!(worker_ipc(include_bytes!("../corpus/worker_ipc/sign")));
    assert!(worker_ipc(include_bytes!("../corpus/worker_ipc/identity")));
    for input in [
        &include_bytes!("../corpus/worker_ipc/java-load")[..],
        include_bytes!("../corpus/worker_ipc/pfx-load"),
        include_bytes!("../corpus/worker_ipc/pkcs8-import"),
    ] {
        assert!(worker_ipc(input));
    }
    #[cfg(unix)]
    for input in [
        &include_bytes!("../corpus/worker_ipc/nss-discover")[..],
        include_bytes!("../corpus/worker_ipc/nss-open"),
        include_bytes!("../corpus/worker_ipc/pkcs11-open"),
    ] {
        assert!(worker_ipc(input));
    }
    assert!(!worker_ipc(include_bytes!(
        "../corpus/worker_ipc/truncated"
    )));
    assert!(!worker_ipc(include_bytes!("../corpus/worker_ipc/trailing")));
    assert!(!worker_ipc(include_bytes!(
        "../corpus/worker_ipc/oversized"
    )));
}

#[test]
fn pdf_document_corpus() {
    assert!(pdf_preflight(include_bytes!(
        "../corpus/pdf_preflight/document.pdf"
    )));
    assert!(!pdf_preflight(include_bytes!(
        "../corpus/pdf_preflight/incomplete"
    )));
}

#[test]
fn enveloped_xml_corpus() {
    assert!(xml_preflight(include_bytes!(
        "../corpus/xml_preflight/document.xml"
    )));
    assert!(!xml_preflight(include_bytes!(
        "../corpus/xml_preflight/incomplete"
    )));
}

#[test]
fn keystore_corpus() {
    use firmica_key_worker::fuzzing::{encrypted_pkcs8, java_keystore, pkcs12_safes};

    for input in [
        &include_bytes!("../corpus/java_keystore/jks-v1")[..],
        include_bytes!("../corpus/java_keystore/case-exact-v2"),
        include_bytes!("../corpus/java_keystore/jceks-v2"),
    ] {
        assert!(java_keystore(input));
    }
    assert!(!java_keystore(include_bytes!(
        "../corpus/java_keystore/invalid-length"
    )));

    for input in [
        &include_bytes!("../corpus/pkcs12_safes/plaintext")[..],
        include_bytes!("../corpus/pkcs12_safes/shrouded"),
    ] {
        assert!(pkcs12_safes(input));
    }

    assert!(encrypted_pkcs8(include_bytes!(
        "../corpus/encrypted_pkcs8/aes256-der"
    )));
    assert!(encrypted_pkcs8(include_bytes!(
        "../corpus/encrypted_pkcs8/aes128-der"
    )));
}

#[test]
fn asic_container_corpus() {
    assert!(!asic_container(include_bytes!(
        "../corpus/asic_container/plain-text"
    )));
    assert!(!asic_container(include_bytes!(
        "../corpus/asic_container/truncated-zip"
    )));
}

#[test]
fn jades_signature_corpus() {
    assert!(jades_signature(include_bytes!(
        "../corpus/jades_signature/flattened-malformed"
    )));
    assert!(jades_signature(include_bytes!(
        "../corpus/jades_signature/alg-none"
    )));
    assert!(!jades_signature(include_bytes!(
        "../corpus/jades_signature/plain-json"
    )));
}

#[test]
fn pades_verify_corpus() {
    assert!(pades_verify(include_bytes!(
        "../corpus/pades_verify/unsigned.pdf"
    )));
    assert!(!pades_verify(include_bytes!(
        "../corpus/pades_verify/incomplete"
    )));
}

#[test]
fn eidas2_parser_corpus() {
    assert!(!cbades_signature(include_bytes!(
        "../corpus/cbades_signature/malformed"
    )));
    assert!(lote_document(include_bytes!(
        "../corpus/lote_document/minimal-json"
    )));
    assert!(!lote_document(include_bytes!(
        "../corpus/lote_document/malformed"
    )));
    assert!(!sd_jwt_vc(include_bytes!("../corpus/sd_jwt_vc/malformed")));
    assert!(!mdoc_document(include_bytes!(
        "../corpus/mdoc_document/malformed"
    )));
    assert!(!status_list(include_bytes!(
        "../corpus/status_list/malformed"
    )));
}

#[test]
fn dnie_pdfa_and_triphase_corpus() {
    assert!(dnie_pkcs15(include_bytes!("../corpus/dnie_pkcs15/odf")));
    assert!(!dnie_pkcs15(include_bytes!(
        "../corpus/dnie_pkcs15/malformed"
    )));
    assert!(dnie_pace(include_bytes!("../corpus/dnie_pace/card-access")));
    assert!(!dnie_pace(include_bytes!("../corpus/dnie_pace/malformed")));
    assert!(!dnie_cwa14890(include_bytes!(
        "../corpus/dnie_cwa14890/malformed"
    )));
    assert!(!dnie_cwa14890(include_bytes!(
        "../corpus/dnie_cwa14890/cvc-truncated"
    )));
    assert!(pdfa_audit(include_bytes!(
        "../corpus/pdfa_audit/unsigned.pdf"
    )));
    assert!(!pdfa_audit(include_bytes!(
        "../corpus/pdfa_audit/incomplete"
    )));
    assert!(triphase_batch(include_bytes!(
        "../corpus/triphase_batch/presign-json"
    )));
    assert!(triphase_batch(include_bytes!(
        "../corpus/triphase_batch/triphase-xml"
    )));
    assert!(!triphase_batch(include_bytes!(
        "../corpus/triphase_batch/malformed"
    )));
}
