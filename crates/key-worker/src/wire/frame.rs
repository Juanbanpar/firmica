use crate::{
    WorkerError, MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES, MAX_PASSWORD_BYTES, MAX_PKCS12_BYTES,
};
use secrecy::{ExposeSecretMut, SecretBox};
use std::io::{Read, Write};

pub(crate) const HELLO: &[u8] = b"FRMKEY\x01";
pub(crate) const MAX_REPLY_BYTES: usize = MAX_CERTIFICATES * (MAX_CERTIFICATE_BYTES + 4) + 64;
pub(crate) const MAX_REQUEST_BYTES: usize = MAX_PKCS12_BYTES + MAX_PASSWORD_BYTES + 16;

pub(crate) type Frame = SecretBox<Vec<u8>>;

pub(super) fn frame(bytes: Vec<u8>) -> Frame {
    SecretBox::new(Box::new(bytes))
}

pub(crate) fn read_frame(
    input: &mut impl Read,
    maximum: usize,
) -> Result<Option<Frame>, WorkerError> {
    let mut length = [0; 4];
    loop {
        match input.read(&mut length[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(WorkerError::Unavailable),
        }
    }
    input
        .read_exact(&mut length[1..])
        .map_err(|_| WorkerError::Protocol)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > maximum {
        return Err(WorkerError::Protocol);
    }
    let mut bytes = frame(vec![0; length]);
    input
        .read_exact(bytes.expose_secret_mut())
        .map_err(|_| WorkerError::Protocol)?;
    Ok(Some(bytes))
}

pub(crate) fn write_frame(output: &mut impl Write, bytes: &[u8]) -> Result<(), WorkerError> {
    let length = u32::try_from(bytes.len()).map_err(|_| WorkerError::Protocol)?;
    output
        .write_all(&length.to_be_bytes())
        .and_then(|_| output.write_all(bytes))
        .and_then(|_| output.flush())
        .map_err(|_| WorkerError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_oversized_and_truncated_frames() {
        for mut input in [
            &[0xff; 4][..],
            &[0; 4][..],
            &[0, 0, 0, 2, 1][..],
            &[0, 0][..],
        ] {
            assert!(read_frame(&mut input, MAX_REQUEST_BYTES).is_err());
        }
    }
}
