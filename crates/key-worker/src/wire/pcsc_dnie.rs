use super::{
    fields::{put, Decoder},
    frame::{frame, Frame, MAX_REPLY_BYTES},
    pkcs11,
};
use crate::{
    PcscCardProtocol, PcscDiscoveredCard, PcscDiscoveredCertificate, PcscDiscoveryResult,
    PcscDnieCredentials, PcscPacePrompt, WorkerError, MAX_CERTIFICATE_BYTES, MAX_PASSWORD_BYTES,
};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretString};

pub(crate) const DISCOVER: u8 = 21;
pub(crate) const OPEN: u8 = 22;
pub(crate) const DISCOVERED: u8 = 23;

const MAX_READER_NAME_BYTES: usize = 512;
const MAX_LABEL_BYTES: usize = 256;
const MAX_CARDS: usize = 16;
const MAX_CERTS_TOTAL: usize = 64;
const MAX_PACE_PROMPTS: usize = 16;

pub(crate) fn discovery_request(can: Option<&SecretString>) -> Result<Frame, WorkerError> {
    let can_text = can.map_or("", ExposeSecret::expose_secret);
    if !valid_secret(can_text) {
        return Err(WorkerError::InvalidInput);
    }
    let mut output = frame(Vec::with_capacity(5 + can_text.len()));
    let bytes = output.expose_secret_mut();
    bytes.push(DISCOVER);
    put(bytes, can_text.as_bytes())?;
    Ok(output)
}

pub(crate) fn decode_discovery_request(bytes: &[u8]) -> Result<Option<SecretString>, WorkerError> {
    let mut decoder = Decoder(bytes);
    if decoder.byte()? != DISCOVER {
        return Err(WorkerError::Protocol);
    }
    let can = std::str::from_utf8(decoder.blob(MAX_PASSWORD_BYTES)?)
        .map_err(|_| WorkerError::Protocol)?;
    decoder.end()?;
    if !valid_secret(can) {
        return Err(WorkerError::Protocol);
    }
    Ok((!can.is_empty()).then(|| SecretString::from(can)))
}

pub(crate) fn open_request(
    reader_name: &str,
    cert_sha256: &[u8; 32],
    key_ref: u8,
    credentials: &PcscDnieCredentials,
) -> Result<Frame, WorkerError> {
    let pin = credentials.pin.expose_secret();
    let can = credentials
        .can
        .as_ref()
        .map_or("", ExposeSecret::expose_secret);
    if !valid_reader_name(reader_name) || pin.is_empty() || !valid_secret(pin) || !valid_secret(can)
    {
        return Err(WorkerError::InvalidInput);
    }
    let capacity = 1 + 4 + reader_name.len() + 4 + 32 + 1 + 4 + pin.len() + 4 + can.len();
    let mut output = frame(Vec::with_capacity(capacity));
    let bytes = output.expose_secret_mut();
    bytes.push(OPEN);
    put(bytes, reader_name.as_bytes())?;
    put(bytes, cert_sha256)?;
    bytes.push(key_ref);
    put(bytes, pin.as_bytes())?;
    put(bytes, can.as_bytes())?;
    Ok(output)
}

pub(crate) struct OpenRequest {
    pub(crate) reader_name: String,
    pub(crate) cert_sha256: [u8; 32],
    pub(crate) key_ref: u8,
    pub(crate) pin: SecretString,
    pub(crate) can: Option<SecretString>,
}

pub(crate) fn decode_open(bytes: &[u8]) -> Result<OpenRequest, WorkerError> {
    let mut decoder = Decoder(bytes);
    if decoder.byte()? != OPEN {
        return Err(WorkerError::Protocol);
    }
    let reader_name = std::str::from_utf8(decoder.blob(MAX_READER_NAME_BYTES)?)
        .map_err(|_| WorkerError::Protocol)?;
    if !valid_reader_name(reader_name) {
        return Err(WorkerError::Protocol);
    }
    let cert_sha256: [u8; 32] = decoder
        .blob(32)?
        .try_into()
        .map_err(|_| WorkerError::Protocol)?;
    let key_ref = decoder.byte()?;
    let pin = std::str::from_utf8(decoder.blob(MAX_PASSWORD_BYTES)?)
        .map_err(|_| WorkerError::Protocol)?;
    let can = std::str::from_utf8(decoder.blob(MAX_PASSWORD_BYTES)?)
        .map_err(|_| WorkerError::Protocol)?;
    decoder.end()?;
    if pin.is_empty() || !valid_secret(pin) || !valid_secret(can) {
        return Err(WorkerError::Protocol);
    }
    Ok(OpenRequest {
        reader_name: reader_name.to_owned(),
        cert_sha256,
        key_ref,
        pin: SecretString::from(pin),
        can: (!can.is_empty()).then(|| SecretString::from(can)),
    })
}

pub(crate) fn encode_reply(result: &PcscDiscoveryResult) -> Result<Frame, WorkerError> {
    if result.cards.len() > MAX_CARDS || result.pace_prompts.len() > MAX_PACE_PROMPTS {
        return Err(WorkerError::Protocol);
    }
    let mut bytes = vec![DISCOVERED, result.cards.len() as u8];
    let mut total_certs = 0usize;
    for card in &result.cards {
        if !valid_reader_name(&card.reader_name) {
            return Err(WorkerError::Protocol);
        }
        put(&mut bytes, card.reader_name.as_bytes())?;
        bytes.push(protocol_code(card.protocol));
        bytes.push(card.pin_retries_left.filter(|&r| r <= 15).unwrap_or(0xFF));
        let cert_count =
            u8::try_from(card.certificates.len()).map_err(|_| WorkerError::Protocol)?;
        total_certs = total_certs
            .checked_add(card.certificates.len())
            .filter(|&n| n <= MAX_CERTS_TOTAL)
            .ok_or(WorkerError::Protocol)?;
        bytes.push(cert_count);
        for cert in &card.certificates {
            if cert.label.len() > MAX_LABEL_BYTES
                || cert.der.is_empty()
                || cert.der.len() > MAX_CERTIFICATE_BYTES
            {
                return Err(WorkerError::Protocol);
            }
            put(&mut bytes, cert.label.as_bytes())?;
            bytes.push(cert.key_ref);
            bytes.push(u8::from(cert.requires_consent));
            put(&mut bytes, &cert.der)?;
        }
    }
    bytes.push(result.pace_prompts.len() as u8);
    for prompt in &result.pace_prompts {
        if !valid_reader_name(&prompt.reader_name) {
            return Err(WorkerError::Protocol);
        }
        put(&mut bytes, prompt.reader_name.as_bytes())?;
        bytes.push(prompt.parameter_id);
    }
    if bytes.len() > MAX_REPLY_BYTES {
        return Err(WorkerError::Protocol);
    }
    Ok(frame(bytes))
}

pub(crate) fn decode_reply(bytes: &[u8]) -> Result<PcscDiscoveryResult, WorkerError> {
    let mut decoder = Decoder(bytes);
    match decoder.byte()? {
        pkcs11::DISCOVERY_ERROR => {
            return Err(pkcs11::decode_error(bytes).unwrap_or(WorkerError::Protocol));
        }
        DISCOVERED => (),
        _ => return Err(WorkerError::Protocol),
    }
    let card_count = usize::from(decoder.byte()?);
    if card_count > MAX_CARDS {
        return Err(WorkerError::Protocol);
    }
    let mut cards = Vec::with_capacity(card_count);
    let mut remaining_certs = MAX_CERTS_TOTAL;
    for _ in 0..card_count {
        let reader_name = std::str::from_utf8(decoder.blob(MAX_READER_NAME_BYTES)?)
            .map_err(|_| WorkerError::Protocol)?;
        if !valid_reader_name(reader_name) {
            return Err(WorkerError::Protocol);
        }
        let protocol = decode_protocol(decoder.byte()?)?;
        let retries_byte = decoder.byte()?;
        let pin_retries_left = match retries_byte {
            0xFF => None,
            0..=15 => Some(retries_byte),
            _ => return Err(WorkerError::Protocol),
        };
        let cert_count = usize::from(decoder.byte()?);
        remaining_certs = remaining_certs
            .checked_sub(cert_count)
            .ok_or(WorkerError::Protocol)?;
        let mut certificates = Vec::with_capacity(cert_count);
        for _ in 0..cert_count {
            let label = std::str::from_utf8(decoder.blob(MAX_LABEL_BYTES)?)
                .map_err(|_| WorkerError::Protocol)?;
            let key_ref = decoder.byte()?;
            let requires_consent = match decoder.byte()? {
                0 => false,
                1 => true,
                _ => return Err(WorkerError::Protocol),
            };
            let der = decoder.blob(MAX_CERTIFICATE_BYTES)?;
            if der.is_empty() {
                return Err(WorkerError::Protocol);
            }
            certificates.push(PcscDiscoveredCertificate {
                label: label.to_owned(),
                key_ref,
                requires_consent,
                der: der.to_vec(),
            });
        }
        cards.push(PcscDiscoveredCard {
            reader_name: reader_name.to_owned(),
            protocol,
            pin_retries_left,
            certificates,
        });
    }
    let prompt_count = usize::from(decoder.byte()?);
    if prompt_count > MAX_PACE_PROMPTS {
        return Err(WorkerError::Protocol);
    }
    let mut pace_prompts = Vec::with_capacity(prompt_count);
    for _ in 0..prompt_count {
        let reader_name = std::str::from_utf8(decoder.blob(MAX_READER_NAME_BYTES)?)
            .map_err(|_| WorkerError::Protocol)?;
        if !valid_reader_name(reader_name) {
            return Err(WorkerError::Protocol);
        }
        let parameter_id = decoder.byte()?;
        pace_prompts.push(PcscPacePrompt {
            reader_name: reader_name.to_owned(),
            parameter_id,
        });
    }
    decoder.end()?;
    Ok(PcscDiscoveryResult {
        cards,
        pace_prompts,
    })
}

fn protocol_code(protocol: PcscCardProtocol) -> u8 {
    match protocol {
        PcscCardProtocol::DnieCwa14890 => 1,
        PcscCardProtocol::DnieNfcPace => 2,
        PcscCardProtocol::Iso7816Pkcs15 => 3,
        PcscCardProtocol::FnmtCeres430 => 4,
    }
}

fn decode_protocol(code: u8) -> Result<PcscCardProtocol, WorkerError> {
    match code {
        1 => Ok(PcscCardProtocol::DnieCwa14890),
        2 => Ok(PcscCardProtocol::DnieNfcPace),
        3 => Ok(PcscCardProtocol::Iso7816Pkcs15),
        4 => Ok(PcscCardProtocol::FnmtCeres430),
        _ => Err(WorkerError::Protocol),
    }
}

fn valid_reader_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_READER_NAME_BYTES && !name.contains('\0')
}

fn valid_secret(value: &str) -> bool {
    value.len() <= MAX_PASSWORD_BYTES && !value.contains('\0')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_discovery_reply_and_errors() {
        let result = PcscDiscoveryResult {
            cards: vec![PcscDiscoveredCard {
                reader_name: "Virtual PCD 00 00".into(),
                protocol: PcscCardProtocol::DnieNfcPace,
                pin_retries_left: Some(3),
                certificates: vec![PcscDiscoveredCertificate {
                    label: "CertFirma".into(),
                    key_ref: 0x02,
                    requires_consent: true,
                    der: vec![0x30, 0x82, 0x01, 0x00],
                }],
            }],
            pace_prompts: vec![PcscPacePrompt {
                reader_name: "ACR122U PICC Interface".into(),
                parameter_id: 13,
            }],
        };
        let encoded = encode_reply(&result).unwrap();
        assert_eq!(decode_reply(encoded.expose_secret()).unwrap(), result);

        let err_frame = pkcs11::error_reply(WorkerError::TokenPinIncorrect {
            retries_left: Some(2),
        });
        assert_eq!(
            decode_reply(&err_frame),
            Err(WorkerError::TokenPinIncorrect {
                retries_left: Some(2),
            })
        );
        assert_eq!(
            decode_reply(&pkcs11::error_reply(WorkerError::TokenCanIncorrect)),
            Err(WorkerError::TokenCanIncorrect)
        );
        assert_eq!(
            decode_reply(&pkcs11::error_reply(WorkerError::TokenPinLocked)),
            Err(WorkerError::TokenPinLocked)
        );
        assert_eq!(
            decode_reply(&pkcs11::error_reply(WorkerError::TokenRemoved)),
            Err(WorkerError::TokenRemoved)
        );
    }

    #[test]
    fn round_trips_open_and_discovery_requests() {
        let req = discovery_request(Some(&SecretString::from("123456"))).unwrap();
        let decoded = decode_discovery_request(req.expose_secret()).unwrap();
        assert_eq!(decoded.unwrap().expose_secret(), "123456");

        let passive = discovery_request(None).unwrap();
        assert!(decode_discovery_request(passive.expose_secret())
            .unwrap()
            .is_none());

        let open = open_request(
            "Virtual PCD 00 00",
            &[0xAA; 32],
            0x02,
            &PcscDnieCredentials {
                pin: SecretString::from("12345678"),
                can: Some(SecretString::from("654321")),
            },
        )
        .unwrap();
        let parsed = decode_open(open.expose_secret()).unwrap();
        assert_eq!(parsed.reader_name, "Virtual PCD 00 00");
        assert_eq!(parsed.cert_sha256, [0xAA; 32]);
        assert_eq!(parsed.key_ref, 0x02);
        assert_eq!(parsed.pin.expose_secret(), "12345678");
        assert_eq!(parsed.can.unwrap().expose_secret(), "654321");
    }
}
