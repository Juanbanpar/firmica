//! Virtual NFC / `IsoDep` APDU bridge server for Android emulators, iOS simulators,
//! and headless contactless PACE/eMRTD test clients.
//!
//! Supports two framing protocols on loopback TCP (`127.0.0.1:35965` default):
//! - [`NfcFraming::LengthPrefixed`]: 2-byte big-endian length prefix + raw C-APDU <-> R-APDU
//!   (direct mirror of Android `IsoDep.transceive()` / iOS `NFCISO7816Tag.sendCommand()`).
//! - [`NfcFraming::JsonLines`]: newline-delimited JSON `{"apdu":"00A4..."}` <->
//!   `{"rapdu":"...9000","sw":"9000"}` for lightweight scripting and simulator harnesses.

use crate::iso7816::Iso7816Card;
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    str::FromStr,
};

/// Default loopback TCP port for the virtual NFC / `IsoDep` APDU bridge.
pub const DEFAULT_NFC_BRIDGE_PORT: u16 = 35965;

/// Wire framing mode for [`serve_nfc_stream`] and [`run_nfc_bridge`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum NfcFraming {
    /// 2-byte big-endian length prefix followed by raw APDU bytes.
    #[default]
    LengthPrefixed,
    /// Line-delimited JSON objects with uppercase hex APDU strings.
    JsonLines,
}

impl FromStr for NfcFraming {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "binary" | "length-prefixed" | "len" | "isodep" => Ok(Self::LengthPrefixed),
            "json" | "jsonl" | "json-lines" => Ok(Self::JsonLines),
            other => Err(format!(
                "unknown NFC bridge framing '{other}' (expected 'length-prefixed' or 'json')"
            )),
        }
    }
}

/// Bind `addr` (e.g. `127.0.0.1:35965`) and serve sequential virtual NFC sessions against `card`.
pub fn run_nfc_bridge(addr: &str, card: &mut Iso7816Card, framing: NfcFraming) -> io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    for incoming in listener.incoming() {
        let stream = incoming?;
        card.power_on();
        let _ = serve_nfc_stream(stream, card, framing);
        card.power_off();
    }
    Ok(())
}

/// Serve one connected virtual NFC / `IsoDep` TCP stream until EOF.
pub fn serve_nfc_stream(
    mut stream: TcpStream,
    card: &mut Iso7816Card,
    framing: NfcFraming,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    match framing {
        NfcFraming::LengthPrefixed => loop {
            let mut len_buf = [0u8; 2];
            match stream.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            let mut apdu = vec![0u8; len];
            stream.read_exact(&mut apdu)?;
            let resp = card.process_apdu(&apdu);
            let resp_len = u16::try_from(resp.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "R-APDU exceeds 64 KiB"))?;
            stream.write_all(&resp_len.to_be_bytes())?;
            stream.write_all(&resp)?;
            stream.flush()?;
        },
        NfcFraming::JsonLines => {
            let reader = BufReader::new(stream.try_clone()?);
            for line in reader.lines() {
                let line = line?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let reply = match extract_json_hex_apdu(trimmed).and_then(decode_hex) {
                    Ok(apdu) => {
                        let resp = card.process_apdu(&apdu);
                        let sw = if resp.len() >= 2 {
                            encode_hex(&resp[resp.len() - 2..])
                        } else {
                            "6F00".to_owned()
                        };
                        format!("{{\"rapdu\":\"{}\",\"sw\":\"{sw}\"}}\n", encode_hex(&resp))
                    }
                    Err(msg) => format!("{{\"error\":\"{msg}\"}}\n"),
                };
                stream.write_all(reply.as_bytes())?;
                stream.flush()?;
            }
            Ok(())
        }
    }
}

/// Helper client for sending one length-prefixed APDU frame over a [`TcpStream`].
pub fn transceive_length_prefixed(stream: &mut TcpStream, apdu: &[u8]) -> io::Result<Vec<u8>> {
    let len = u16::try_from(apdu.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "C-APDU exceeds 64 KiB"))?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(apdu)?;
    stream.flush()?;
    let mut rlen_buf = [0u8; 2];
    stream.read_exact(&mut rlen_buf)?;
    let rlen = u16::from_be_bytes(rlen_buf) as usize;
    let mut rapdu = vec![0u8; rlen];
    stream.read_exact(&mut rapdu)?;
    Ok(rapdu)
}

fn extract_json_hex_apdu(line: &str) -> Result<String, &'static str> {
    let idx = line.find("\"apdu\"").ok_or("missing apdu field")?;
    let after = &line[idx + 6..];
    let colon = after.find(':').ok_or("missing colon")?;
    let rest = after[colon + 1..].trim_start();
    let rest = rest.strip_prefix('"').ok_or("apdu must be a hex string")?;
    let end = rest.find('"').ok_or("unterminated hex string")?;
    Ok(rest[..end].to_owned())
}

fn decode_hex(s: String) -> Result<Vec<u8>, &'static str> {
    let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("odd hex length");
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for &[hi_b, lo_b] in clean.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b).ok_or("invalid hex")?;
        let lo = hex_nibble(lo_b).ok_or("invalid hex")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
