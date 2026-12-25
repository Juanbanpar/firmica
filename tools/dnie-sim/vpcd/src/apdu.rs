//! ISO/IEC 7816-4 Command APDU (short and extended Lc/Le) parser and Response APDU encoder.

/// Standard ISO/IEC 7816-4 status word `90 00` (normal completion).
pub const SW_OK: [u8; 2] = [0x90, 0x00];
/// Wrong length (`67 00`).
pub const SW_WRONG_LENGTH: [u8; 2] = [0x67, 0x00];
/// Command chaining not supported (`68 84`).
pub const SW_CHAINING_NOT_SUPPORTED: [u8; 2] = [0x68, 0x84];
/// Security status not satisfied (`69 82`).
pub const SW_SECURITY_NOT_SATISFIED: [u8; 2] = [0x69, 0x82];
/// Authentication method blocked / PIN locked (`69 83`).
pub const SW_AUTH_METHOD_BLOCKED: [u8; 2] = [0x69, 0x83];
/// Conditions of use not satisfied (`69 85`).
pub const SW_CONDITIONS_NOT_SATISFIED: [u8; 2] = [0x69, 0x85];
/// Command not allowed (`69 86`).
pub const SW_COMMAND_NOT_ALLOWED: [u8; 2] = [0x69, 0x86];
/// Expected secure messaging data objects missing (`69 87`).
pub const SW_SM_DATA_MISSING: [u8; 2] = [0x69, 0x87];
/// Incorrect secure messaging data objects (`69 88`).
pub const SW_SM_DATA_INCORRECT: [u8; 2] = [0x69, 0x88];
/// Incorrect parameters in command data field (`6A 80`).
pub const SW_WRONG_DATA: [u8; 2] = [0x6A, 0x80];
/// File or application not found (`6A 82`).
pub const SW_FILE_NOT_FOUND: [u8; 2] = [0x6A, 0x82];
/// Referenced data or key not found (`6A 88`).
pub const SW_REF_DATA_NOT_FOUND: [u8; 2] = [0x6A, 0x88];
/// Wrong parameters P1-P2 / offset outside EF (`6B 00`).
pub const SW_WRONG_P1P2: [u8; 2] = [0x6B, 0x00];
/// Instruction byte not supported (`6D 00`).
pub const SW_INS_NOT_SUPPORTED: [u8; 2] = [0x6D, 0x00];
/// Class byte not supported (`6E 00`).
pub const SW_CLA_NOT_SUPPORTED: [u8; 2] = [0x6E, 0x00];
/// Internal / unrecoverable card error (`6F 00`).
pub const SW_UNKNOWN: [u8; 2] = [0x6F, 0x00];

/// Verification failed; `retries & 0x0F` attempts remaining (`63 Cx`).
pub const fn sw_verify_retries(retries: u8) -> [u8; 2] {
    [0x63, 0xC0 | (retries & 0x0F)]
}

/// Response bytes still available for `GET RESPONSE` (`61 xx`).
pub const fn sw_bytes_remaining(remaining: usize) -> [u8; 2] {
    let xx = if remaining > 255 {
        0x00
    } else {
        remaining as u8
    };
    [0x61, xx]
}

/// Parsed ISO/IEC 7816-4 Command APDU.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandApdu {
    /// Class byte.
    pub cla: u8,
    /// Instruction byte.
    pub ins: u8,
    /// Parameter 1.
    pub p1: u8,
    /// Parameter 2.
    pub p2: u8,
    /// Command data payload (empty for Case 1 / Case 2).
    pub data: Vec<u8>,
    /// Expected maximum response length `Le` (`None` for Case 1 / Case 3).
    pub le: Option<usize>,
}

impl CommandApdu {
    /// Whether this APDU carries the ISO/IEC 7816-4 command chaining bit (`CLA & 0x10 != 0`).
    pub const fn is_chained(&self) -> bool {
        (self.cla & 0x10) != 0
    }

    /// Whether this APDU uses ISO/IEC 7816-4 Secure Messaging (`(CLA & 0x0C) == 0x0C`).
    pub const fn is_secure_messaging(&self) -> bool {
        (self.cla & 0x0C) == 0x0C
    }

    /// Parse raw ISO/IEC 7816-4 short or extended C-APDU bytes.
    pub fn parse(raw: &[u8]) -> Result<Self, [u8; 2]> {
        if raw.len() < 4 {
            return Err(SW_WRONG_LENGTH);
        }
        let cla = raw[0];
        let ins = raw[1];
        let p1 = raw[2];
        let p2 = raw[3];
        let body = &raw[4..];

        // Case 1: header only
        if body.is_empty() {
            return Ok(Self {
                cla,
                ins,
                p1,
                p2,
                data: Vec::new(),
                le: None,
            });
        }

        // Case 2S: single byte Le
        if body.len() == 1 {
            let le = if body[0] == 0 { 256 } else { body[0] as usize };
            return Ok(Self {
                cla,
                ins,
                p1,
                p2,
                data: Vec::new(),
                le: Some(le),
            });
        }

        // Extended Lc/Le begins with 0x00 when body.len() >= 3
        if body[0] == 0x00 && body.len() >= 3 {
            // Case 2E: 0x00 Le1 Le2
            if body.len() == 3 {
                let raw_le = u16::from_be_bytes([body[1], body[2]]) as usize;
                let le = if raw_le == 0 { 65536 } else { raw_le };
                return Ok(Self {
                    cla,
                    ins,
                    p1,
                    p2,
                    data: Vec::new(),
                    le: Some(le),
                });
            }
            // Case 3E / 4E: 0x00 Lc1 Lc2 Data [Le1 Le2]
            let lc = u16::from_be_bytes([body[1], body[2]]) as usize;
            let rest = &body[3..];
            if rest.len() == lc {
                return Ok(Self {
                    cla,
                    ins,
                    p1,
                    p2,
                    data: rest.to_vec(),
                    le: None,
                });
            }
            if rest.len() == lc + 2 {
                let raw_le = u16::from_be_bytes([rest[lc], rest[lc + 1]]) as usize;
                let le = if raw_le == 0 { 65536 } else { raw_le };
                return Ok(Self {
                    cla,
                    ins,
                    p1,
                    p2,
                    data: rest[..lc].to_vec(),
                    le: Some(le),
                });
            }
            return Err(SW_WRONG_LENGTH);
        }

        // Short Case 3S / 4S: Lc Data [Le]
        let lc = body[0] as usize;
        let rest = &body[1..];
        if rest.len() == lc {
            return Ok(Self {
                cla,
                ins,
                p1,
                p2,
                data: rest.to_vec(),
                le: None,
            });
        }
        if rest.len() == lc + 1 {
            let le = if rest[lc] == 0 {
                256
            } else {
                rest[lc] as usize
            };
            return Ok(Self {
                cla,
                ins,
                p1,
                p2,
                data: rest[..lc].to_vec(),
                le: Some(le),
            });
        }
        Err(SW_WRONG_LENGTH)
    }
}

/// ISO/IEC 7816-4 Response APDU (`[data...] || SW1 || SW2`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResponseApdu {
    /// Optional response payload bytes.
    pub data: Vec<u8>,
    /// Status word `[SW1, SW2]`.
    pub sw: [u8; 2],
}

impl ResponseApdu {
    /// Construct a status-only response.
    pub const fn status(sw: [u8; 2]) -> Self {
        Self {
            data: Vec::new(),
            sw,
        }
    }

    /// Construct a successful `90 00` response carrying `data`.
    pub const fn ok(data: Vec<u8>) -> Self {
        Self { data, sw: SW_OK }
    }

    /// Encode to wire bytes (`data || sw`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.data.len() + 2);
        out.extend_from_slice(&self.data);
        out.extend_from_slice(&self.sw);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_four_iso7816_apdu_cases() {
        let c1 = CommandApdu::parse(&[0x00, 0x20, 0x00, 0x01]).unwrap();
        assert!(c1.data.is_empty());
        assert_eq!(c1.le, None);

        let c2 = CommandApdu::parse(&[0x00, 0xB0, 0x00, 0x00, 0x00]).unwrap();
        assert!(c2.data.is_empty());
        assert_eq!(c2.le, Some(256));

        let c3 = CommandApdu::parse(&[0x00, 0xA4, 0x00, 0x0C, 0x02, 0x3F, 0x00]).unwrap();
        assert_eq!(c3.data, vec![0x3F, 0x00]);
        assert_eq!(c3.le, None);

        let c4 = CommandApdu::parse(&[0x00, 0xA4, 0x04, 0x00, 0x02, 0xA0, 0x00, 0x00]).unwrap();
        assert_eq!(c4.data, vec![0xA0, 0x00]);
        assert_eq!(c4.le, Some(256));

        // Extended Case 4E
        let c4e = CommandApdu::parse(&[
            0x00, 0x2A, 0x9E, 0x9A, 0x00, 0x00, 0x02, 0xAA, 0xBB, 0x01, 0x00,
        ])
        .unwrap();
        assert_eq!(c4e.data, vec![0xAA, 0xBB]);
        assert_eq!(c4e.le, Some(256));
    }
}
