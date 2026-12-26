//! Live loopback RFC 5280 CRL and RFC 6960 OCSP responder (`dnie-sim ca-server`)
//! signed dynamically by the virtual card's synthetic issuing Sub-CA (`AC DNIE 001 TEST`).

use crate::state::{KeySlot, RevocationEntry, VirtualCard};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use openssl::{
    hash::MessageDigest,
    sha::{sha1, sha256},
    sign::Signer,
};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_OCSP_BODY_BYTES: usize = 16 * 1024;
const OID_SHA1: &[u8] = &[0x2B, 0x0E, 0x03, 0x02, 0x1A];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_OCSP_BASIC: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
const OID_OCSP_NONCE: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02];
const OID_CRL_NUMBER: &[u8] = &[0x55, 0x1D, 0x14];
const OID_CRL_REASON: &[u8] = &[0x55, 0x1D, 0x15];

/// Build a fresh DER-encoded RFC 5280 X.509 v2 CRL signed by the virtual card's Sub-CA.
pub fn build_crl_der(card: &VirtualCard) -> Result<Vec<u8>, String> {
    let (crl_number, revoked) = card.revocation_snapshot();
    let now = unix_now();
    let next_update = now + 24 * 3600;

    card.with_bundle(|bundle| {
        let sub_key = bundle
            .sub_ca_key
            .as_ref()
            .ok_or("virtual card bundle has no Sub-CA private key for CRL signing")?;
        let issuer_tlv = extract_cert_subject_tlv(&bundle.sub_ca_der)?;
        let auth_serial = extract_cert_serial_tlv(&bundle.auth_cert_der)?;
        let sign_serial = extract_cert_serial_tlv(&bundle.sign_cert_der)?;

        let sig_alg = alg_id(OID_SHA256_WITH_RSA);
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&tlv(0x02, &[0x01])); // version v2
        tbs_body.extend_from_slice(&sig_alg);
        tbs_body.extend_from_slice(issuer_tlv);
        tbs_body.extend_from_slice(&encode_generalized_time(now));
        tbs_body.extend_from_slice(&encode_generalized_time(next_update));

        if !revoked.is_empty() {
            let mut entries = Vec::new();
            for (slot, entry) in &revoked {
                let serial_tlv = match slot {
                    KeySlot::Authentication => auth_serial,
                    KeySlot::Signature => sign_serial,
                };
                let mut rev_entry = Vec::new();
                rev_entry.extend_from_slice(serial_tlv);
                rev_entry.extend_from_slice(&encode_generalized_time(entry.revoked_at_unix));
                // crlEntryExtensions: CRLReason (2.5.29.21)
                let reason_ext = {
                    let mut e = tlv(0x06, OID_CRL_REASON);
                    e.extend_from_slice(&tlv(0x04, &tlv(0x0A, &[entry.reason.as_u8()])));
                    tlv(0x30, &e)
                };
                rev_entry.extend_from_slice(&tlv(0x30, &reason_ext));
                entries.extend_from_slice(&tlv(0x30, &rev_entry));
            }
            tbs_body.extend_from_slice(&tlv(0x30, &entries));
        }

        // crlExtensions [0] EXPLICIT SEQUENCE { cRLNumber (2.5.29.20) }
        let crl_num_ext = {
            let mut e = tlv(0x06, OID_CRL_NUMBER);
            e.extend_from_slice(&tlv(0x04, &encode_uint_tlv(crl_number)));
            tlv(0x30, &e)
        };
        tbs_body.extend_from_slice(&tlv(0xA0, &tlv(0x30, &crl_num_ext)));

        let tbs_crl = tlv(0x30, &tbs_body);
        let mut signer = Signer::new(MessageDigest::sha256(), sub_key)
            .map_err(|e| format!("CRL signer init: {e}"))?;
        signer
            .update(&tbs_crl)
            .map_err(|e| format!("CRL sign update: {e}"))?;
        let sig = signer
            .sign_to_vec()
            .map_err(|e| format!("CRL sign final: {e}"))?;

        let mut crl_body = Vec::new();
        crl_body.extend_from_slice(&tbs_crl);
        crl_body.extend_from_slice(&sig_alg);
        crl_body.extend_from_slice(&bitstring(&sig));
        Ok(tlv(0x30, &crl_body))
    })
}

/// Process a DER-encoded RFC 6960 `OCSPRequest` and return a signed DER `OCSPResponse`.
pub fn handle_ocsp_request_der(card: &VirtualCard, req_der: &[u8]) -> Result<Vec<u8>, String> {
    let parsed = parse_ocsp_request(req_der)?;
    let now = unix_now();
    let next_update = now + 24 * 3600;
    let auth_rev = card.revocation_entry(KeySlot::Authentication);
    let sign_rev = card.revocation_entry(KeySlot::Signature);

    card.with_bundle(|bundle| {
        let sub_key = bundle
            .sub_ca_key
            .as_ref()
            .ok_or("virtual card bundle has no Sub-CA private key for OCSP signing")?;
        let sub_subject_tlv = extract_cert_subject_tlv(&bundle.sub_ca_der)?;
        let sub_pubkey_bits = extract_cert_pubkey_bits(&bundle.sub_ca_der)?;
        let auth_serial = extract_cert_serial_value(&bundle.auth_cert_der)?;
        let sign_serial = extract_cert_serial_value(&bundle.sign_cert_der)?;

        let sub_name_sha1 = sha1(sub_subject_tlv);
        let sub_name_sha256 = sha256(sub_subject_tlv);
        let sub_key_sha1 = sha1(sub_pubkey_bits);
        let sub_key_sha256 = sha256(sub_pubkey_bits);

        let mut single_responses = Vec::new();
        for cert_id in &parsed.cert_ids {
            let issuer_matches = match cert_id.hash_oid.as_slice() {
                OID_SHA1 => {
                    cert_id.issuer_name_hash == sub_name_sha1
                        && cert_id.issuer_key_hash == sub_key_sha1
                }
                OID_SHA256 => {
                    cert_id.issuer_name_hash == sub_name_sha256
                        && cert_id.issuer_key_hash == sub_key_sha256
                }
                _ => false,
            };

            let status_tlv = if issuer_matches && cert_id.serial_value == auth_serial {
                encode_cert_status(auth_rev)
            } else if issuer_matches && cert_id.serial_value == sign_serial {
                encode_cert_status(sign_rev)
            } else {
                vec![0x82, 0x00] // unknown [2] IMPLICIT NULL
            };

            let mut single = Vec::new();
            single.extend_from_slice(&cert_id.raw_tlv);
            single.extend_from_slice(&status_tlv);
            single.extend_from_slice(&encode_generalized_time(now)); // thisUpdate
            single.extend_from_slice(&tlv(0xA0, &encode_generalized_time(next_update))); // nextUpdate [0]
            single_responses.extend_from_slice(&tlv(0x30, &single));
        }

        // ResponseData ::= SEQUENCE { responderID [1] byName, producedAt, responses, [1] responseExtensions? }
        let mut tbs_resp = Vec::new();
        tbs_resp.extend_from_slice(&tlv(0xA1, sub_subject_tlv)); // responderID byName [1]
        tbs_resp.extend_from_slice(&encode_generalized_time(now)); // producedAt
        tbs_resp.extend_from_slice(&tlv(0x30, &single_responses));
        if let Some(ref nonce_ext_tlv) = parsed.nonce_extension_tlv {
            tbs_resp.extend_from_slice(&tlv(0xA1, &tlv(0x30, nonce_ext_tlv)));
        }
        let tbs_der = tlv(0x30, &tbs_resp);

        let mut signer = Signer::new(MessageDigest::sha256(), sub_key)
            .map_err(|e| format!("OCSP signer init: {e}"))?;
        signer
            .update(&tbs_der)
            .map_err(|e| format!("OCSP sign update: {e}"))?;
        let sig = signer
            .sign_to_vec()
            .map_err(|e| format!("OCSP sign final: {e}"))?;

        let mut basic_body = Vec::new();
        basic_body.extend_from_slice(&tbs_der);
        basic_body.extend_from_slice(&alg_id(OID_SHA256_WITH_RSA));
        basic_body.extend_from_slice(&bitstring(&sig));
        basic_body.extend_from_slice(&tlv(0xA0, &tlv(0x30, &bundle.sub_ca_der)));
        let basic_der = tlv(0x30, &basic_body);

        let mut resp_bytes_body = Vec::new();
        resp_bytes_body.extend_from_slice(&tlv(0x06, OID_OCSP_BASIC));
        resp_bytes_body.extend_from_slice(&tlv(0x04, &basic_der));
        let resp_bytes = tlv(0x30, &resp_bytes_body);

        let mut ocsp_resp = Vec::new();
        ocsp_resp.extend_from_slice(&tlv(0x0A, &[0x00])); // OCSPResponseStatus = successful (0)
        ocsp_resp.extend_from_slice(&tlv(0xA0, &resp_bytes));
        Ok(tlv(0x30, &ocsp_resp))
    })
}

/// Spawn a loopback-only (`127.0.0.1`) HTTP/1.1 CRL + OCSP + CA-PEM responder sharing `card`.
pub fn spawn_ca_http_server(port: u16, card: VirtualCard) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let bound = listener.local_addr()?;
    thread::Builder::new()
        .name("dnie-sim-ca-http".to_owned())
        .spawn(move || {
            for incoming in listener.incoming() {
                let Ok(stream) = incoming else {
                    continue;
                };
                let card_clone = card.clone();
                let _ = thread::Builder::new()
                    .name("dnie-sim-ca-req".to_owned())
                    .spawn(move || {
                        let _ = handle_http_connection(stream, &card_clone);
                    });
            }
        })?;
    Ok(bound)
}

fn handle_http_connection(mut stream: TcpStream, card: &VirtualCard) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_length: usize = 0;
    loop {
        let mut header = String::new();
        let n = reader.read_line(&mut header)?;
        if n == 0 || header == "\r\n" || header == "\n" {
            break;
        }
        if let Some((k, v)) = header.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }

    if content_length > MAX_OCSP_BODY_BYTES {
        return write_http_response(&mut stream, 413, "text/plain", b"payload too large");
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    match (method, path) {
        ("GET", p) if p.starts_with("/crls/") && p.ends_with(".crl") => match build_crl_der(card) {
            Ok(der) => write_http_response(&mut stream, 200, "application/pkix-crl", &der),
            Err(e) => write_http_response(&mut stream, 500, "text/plain", e.as_bytes()),
        },
        ("POST", "/ocsp") => match handle_ocsp_request_der(card, &body) {
            Ok(der) => write_http_response(&mut stream, 200, "application/ocsp-response", &der),
            Err(e) => write_http_response(&mut stream, 400, "text/plain", e.as_bytes()),
        },
        ("GET", p) if p.starts_with("/ocsp/") => {
            let encoded = percent_decode(&p["/ocsp/".len()..]);
            match BASE64.decode(encoded.as_bytes()) {
                Ok(req_der) => match handle_ocsp_request_der(card, &req_der) {
                    Ok(der) => {
                        write_http_response(&mut stream, 200, "application/ocsp-response", &der)
                    }
                    Err(e) => write_http_response(&mut stream, 400, "text/plain", e.as_bytes()),
                },
                Err(_) => write_http_response(&mut stream, 400, "text/plain", b"invalid base64"),
            }
        }
        ("GET", "/ca-chain.pem") => {
            let pem = card.with_bundle(|b| b.ca_chain_pem());
            match pem {
                Ok(p) => {
                    write_http_response(&mut stream, 200, "application/x-pem-file", p.as_bytes())
                }
                Err(e) => {
                    write_http_response(&mut stream, 500, "text/plain", e.to_string().as_bytes())
                }
            }
        }
        ("GET", "/csca.pem") => {
            let pem = card.with_bundle(|b| b.csca_pem());
            match pem {
                Ok(p) => {
                    write_http_response(&mut stream, 200, "application/x-pem-file", p.as_bytes())
                }
                Err(e) => {
                    write_http_response(&mut stream, 500, "text/plain", e.to_string().as_bytes())
                }
            }
        }
        _ => write_http_response(&mut stream, 404, "text/plain", b"not found"),
    }
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// --- OCSP Request parser ---

struct ParsedCertId {
    raw_tlv: Vec<u8>,
    hash_oid: Vec<u8>,
    issuer_name_hash: Vec<u8>,
    issuer_key_hash: Vec<u8>,
    serial_value: Vec<u8>,
}

struct ParsedOcspRequest {
    cert_ids: Vec<ParsedCertId>,
    nonce_extension_tlv: Option<Vec<u8>>,
}

fn parse_ocsp_request(der: &[u8]) -> Result<ParsedOcspRequest, String> {
    let (req_body, _) = expect_tag(der, 0x30)?;
    let (tbs_body, _) = expect_tag(req_body, 0x30)?;
    let mut r = tbs_body;
    // Skip optional [0] version and [1] requestorName
    if r.first() == Some(&0xA0) {
        let (_, tail) = read_tlv_value(&r[1..])?;
        r = tail;
    }
    if r.first() == Some(&0xA1) {
        let (_, tail) = read_tlv_value(&r[1..])?;
        r = tail;
    }
    let (req_list, rest) = expect_tag(r, 0x30)?;
    let mut cert_ids = Vec::new();
    let mut rl = req_list;
    while !rl.is_empty() {
        let (one_req, tail) = expect_tag(rl, 0x30)?;
        rl = tail;
        let cid_len = full_tlv_len(one_req)?;
        let raw_slice = &one_req[..cid_len];
        let (cid_body, _) = expect_tag(raw_slice, 0x30)?;
        let (alg_body, cr) = expect_tag(cid_body, 0x30)?;
        let (hash_oid, _) = expect_tag(alg_body, 0x06)?;
        let (name_hash, cr) = expect_tag(cr, 0x04)?;
        let (key_hash, cr) = expect_tag(cr, 0x04)?;
        let (serial_val, _) = expect_tag(cr, 0x02)?;
        cert_ids.push(ParsedCertId {
            raw_tlv: raw_slice.to_vec(),
            hash_oid: hash_oid.to_vec(),
            issuer_name_hash: name_hash.to_vec(),
            issuer_key_hash: key_hash.to_vec(),
            serial_value: serial_val.to_vec(),
        });
    }
    if cert_ids.is_empty() {
        return Err("OCSP request contains no CertID entries".to_owned());
    }

    // Check optional [2] requestExtensions for id-pkix-ocsp-nonce
    let mut nonce_extension_tlv = None;
    if rest.first() == Some(&0xA2) {
        if let Ok((ext_wrap, _)) = read_tlv_value(&rest[1..]) {
            if let Ok((mut exts, _)) = expect_tag(ext_wrap, 0x30) {
                while !exts.is_empty() {
                    let Ok(ext_len) = full_tlv_len(exts) else {
                        break;
                    };
                    let raw_ext = &exts[..ext_len];
                    exts = &exts[ext_len..];
                    if let Ok((ext_body, _)) = expect_tag(raw_ext, 0x30) {
                        if let Ok((oid, _)) = expect_tag(ext_body, 0x06) {
                            if oid == OID_OCSP_NONCE {
                                nonce_extension_tlv = Some(raw_ext.to_vec());
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(ParsedOcspRequest {
        cert_ids,
        nonce_extension_tlv,
    })
}

fn encode_cert_status(entry: Option<RevocationEntry>) -> Vec<u8> {
    match entry {
        None => vec![0x80, 0x00], // good [0] IMPLICIT NULL
        Some(rev) => {
            let mut body = Vec::new();
            body.extend_from_slice(&encode_generalized_time(rev.revoked_at_unix));
            body.extend_from_slice(&tlv(0xA0, &tlv(0x0A, &[rev.reason.as_u8()])));
            tlv(0xA1, &body) // revoked [1] IMPLICIT RevokedInfo
        }
    }
}

// --- DER & X.509 extraction helpers ---

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000)
}

fn encode_generalized_time(unix_secs: u64) -> Vec<u8> {
    // Civil date from Unix days (Howard Hinnant algorithm)
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    let s = format!("{year:04}{m:02}{d:02}{hour:02}{min:02}{sec:02}Z");
    tlv(0x18, s.as_bytes())
}

fn encode_uint_tlv(v: u64) -> Vec<u8> {
    let be = v.to_be_bytes();
    let start = be.iter().position(|&b| b != 0).unwrap_or(7);
    let slice = &be[start..];
    if slice[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(slice.len() + 1);
        padded.push(0x00);
        padded.extend_from_slice(slice);
        tlv(0x02, &padded)
    } else {
        tlv(0x02, slice)
    }
}

fn alg_id(oid: &[u8]) -> Vec<u8> {
    let mut b = tlv(0x06, oid);
    b.extend_from_slice(&[0x05, 0x00]);
    tlv(0x30, &b)
}

fn bitstring(bytes: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(bytes.len() + 1);
    b.push(0x00);
    b.extend_from_slice(bytes);
    tlv(0x03, &b)
}

fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 4);
    out.push(tag);
    if val.len() < 0x80 {
        out.push(val.len() as u8);
    } else if val.len() <= 0xFF {
        out.push(0x81);
        out.push(val.len() as u8);
    } else {
        out.push(0x82);
        out.push((val.len() >> 8) as u8);
        out.push((val.len() & 0xFF) as u8);
    }
    out.extend_from_slice(val);
    out
}

fn read_tlv_value(bytes: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let (&first, rest) = bytes.split_first().ok_or("truncated DER length")?;
    let (len, tail) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7F) as usize;
        if count == 0 || count > 2 || rest.len() < count {
            return Err("invalid DER length".to_owned());
        }
        let mut l = 0usize;
        for &b in &rest[..count] {
            l = (l << 8) | (b as usize);
        }
        (l, &rest[count..])
    };
    if tail.len() < len {
        return Err("truncated DER value".to_owned());
    }
    Ok((&tail[..len], &tail[len..]))
}

fn expect_tag(bytes: &[u8], tag: u8) -> Result<(&[u8], &[u8]), String> {
    let (&t, rest) = bytes.split_first().ok_or("unexpected EOF")?;
    if t != tag {
        return Err(format!("expected tag 0x{tag:02X}, got 0x{t:02X}"));
    }
    read_tlv_value(rest)
}

fn full_tlv_len(bytes: &[u8]) -> Result<usize, String> {
    if bytes.len() < 2 {
        return Err("truncated TLV".to_owned());
    }
    let (_, rest) = read_tlv_value(&bytes[1..])?;
    Ok(bytes.len() - rest.len())
}

fn tbs_fields(cert_der: &[u8]) -> Result<&[u8], String> {
    let (cert_body, _) = expect_tag(cert_der, 0x30)?;
    let (tbs_body, _) = expect_tag(cert_body, 0x30)?;
    if tbs_body.first() == Some(&0xA0) {
        let (_, tail) = read_tlv_value(&tbs_body[1..])?;
        Ok(tail)
    } else {
        Ok(tbs_body)
    }
}

fn extract_cert_serial_tlv(cert_der: &[u8]) -> Result<&[u8], String> {
    let r = tbs_fields(cert_der)?;
    let len = full_tlv_len(r)?;
    Ok(&r[..len])
}

fn extract_cert_serial_value(cert_der: &[u8]) -> Result<&[u8], String> {
    let r = tbs_fields(cert_der)?;
    let (val, _) = expect_tag(r, 0x02)?;
    Ok(val)
}

fn extract_cert_subject_tlv(cert_der: &[u8]) -> Result<&[u8], String> {
    let mut r = tbs_fields(cert_der)?;
    // skip serial, signature, issuer, validity (4 TLVs)
    for _ in 0..4 {
        let len = full_tlv_len(r)?;
        r = &r[len..];
    }
    let subj_len = full_tlv_len(r)?;
    Ok(&r[..subj_len])
}

fn extract_cert_pubkey_bits(cert_der: &[u8]) -> Result<&[u8], String> {
    let mut r = tbs_fields(cert_der)?;
    // skip serial, signature, issuer, validity, subject (5 TLVs)
    for _ in 0..5 {
        let len = full_tlv_len(r)?;
        r = &r[len..];
    }
    let (spki_body, _) = expect_tag(r, 0x30)?;
    let alg_len = full_tlv_len(spki_body)?;
    let (bs, _) = expect_tag(&spki_body[alg_len..], 0x03)?;
    if bs.is_empty() {
        return Err("empty SPKI BIT STRING".to_owned());
    }
    Ok(&bs[1..]) // skip unused-bits byte
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{CardConfig, Preset};
    use crate::state::RevocationReason;
    use openssl::x509::X509;
    use std::process::Command;

    #[test]
    fn live_crl_and_ocsp_server_reflect_dynamic_revoke_and_unrevoke() {
        let card = VirtualCard::new(CardConfig::from_preset(Preset::Dnie30Rsa2048)).unwrap();
        let addr = spawn_ca_http_server(0, card.clone()).unwrap();

        // Verify CRL via OpenSSL CLI when available
        let has_openssl = Command::new("openssl")
            .arg("version")
            .output()
            .is_ok_and(|o| o.status.success());

        if has_openssl {
            let dir = tempfile::tempdir().unwrap();
            let ca_chain_path = dir.path().join("ca-chain.pem");
            let sub_path = dir.path().join("sub-ca.pem");
            let sign_path = dir.path().join("sign-cert.pem");
            let crl_path = dir.path().join("dnie.crl");

            let certs = card.certificates_der().unwrap();
            let chain_pem = card.with_bundle(|b| b.ca_chain_pem()).unwrap();
            std::fs::write(&ca_chain_path, chain_pem).unwrap();
            std::fs::write(
                &sub_path,
                X509::from_der(&certs.sub_ca_der).unwrap().to_pem().unwrap(),
            )
            .unwrap();
            std::fs::write(
                &sign_path,
                X509::from_der(&certs.sign_cert_der)
                    .unwrap()
                    .to_pem()
                    .unwrap(),
            )
            .unwrap();

            // 1. Initially CertFirma is GOOD on OCSP
            let url = format!("http://{addr}/ocsp");
            let out_good = Command::new("openssl")
                .args([
                    "ocsp",
                    "-issuer",
                    &sub_path.to_string_lossy(),
                    "-cert",
                    &sign_path.to_string_lossy(),
                    "-url",
                    &url,
                    "-CAfile",
                    &ca_chain_path.to_string_lossy(),
                ])
                .output()
                .unwrap();
            let stdout_good = String::from_utf8_lossy(&out_good.stdout);
            let stderr_good = String::from_utf8_lossy(&out_good.stderr);
            assert!(
                out_good.status.success() && stdout_good.contains(": good"),
                "expected OCSP good:\nstdout: {stdout_good}\nstderr: {stderr_good}"
            );

            // 2. Revoke CertFirma dynamically -> OCSP returns REVOKED and CRL verifies with revoked serial
            card.revoke(KeySlot::Signature, RevocationReason::KeyCompromise);
            let crl_der = build_crl_der(&card).unwrap();
            std::fs::write(&crl_path, &crl_der).unwrap();

            let crl_check = Command::new("openssl")
                .args([
                    "crl",
                    "-inform",
                    "DER",
                    "-in",
                    &crl_path.to_string_lossy(),
                    "-CAfile",
                    &ca_chain_path.to_string_lossy(),
                    "-text",
                ])
                .output()
                .unwrap();
            let crl_text = String::from_utf8_lossy(&crl_check.stdout);
            assert!(
                crl_check.status.success()
                    && crl_text.contains("Key Compromise")
                    && crl_text.contains("Revoked Certificates:"),
                "CRL verification failed:\n{}\n{}",
                crl_text,
                String::from_utf8_lossy(&crl_check.stderr)
            );

            let out_rev = Command::new("openssl")
                .args([
                    "ocsp",
                    "-issuer",
                    &sub_path.to_string_lossy(),
                    "-cert",
                    &sign_path.to_string_lossy(),
                    "-url",
                    &url,
                    "-CAfile",
                    &ca_chain_path.to_string_lossy(),
                ])
                .output()
                .unwrap();
            let stdout_rev = String::from_utf8_lossy(&out_rev.stdout);
            assert!(
                out_rev.status.success() && stdout_rev.contains(": revoked"),
                "expected OCSP revoked:\nstdout: {stdout_rev}\nstderr: {}",
                String::from_utf8_lossy(&out_rev.stderr)
            );

            // 3. Unrevoke -> OCSP returns GOOD again
            card.unrevoke(KeySlot::Signature);
            let out_good2 = Command::new("openssl")
                .args([
                    "ocsp",
                    "-issuer",
                    &sub_path.to_string_lossy(),
                    "-cert",
                    &sign_path.to_string_lossy(),
                    "-url",
                    &url,
                    "-CAfile",
                    &ca_chain_path.to_string_lossy(),
                ])
                .output()
                .unwrap();
            assert!(
                out_good2.status.success()
                    && String::from_utf8_lossy(&out_good2.stdout).contains(": good")
            );
        }
    }
}
