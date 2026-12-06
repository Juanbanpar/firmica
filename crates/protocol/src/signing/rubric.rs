use super::{decode, RequestError};
use firmica_signing::format::{
    RubricImage, RubricImageData, MAX_RUBRIC_IMAGE_BYTES, MAX_RUBRIC_IMAGE_DIMENSION,
};
use std::io::Cursor;

const MAX_DECODED_IMAGE_BYTES: usize = 16 * 1024 * 1024;
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Decode and strictly validate a Base64-encoded JPEG or PNG rubric image
/// (`signatureRubricImage`) within tight byte and dimension limits.
pub(super) fn decode_rubric_image(encoded: &str) -> Result<RubricImage, RequestError> {
    let compact: String = encoded
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact.is_empty() || compact.len() > MAX_RUBRIC_IMAGE_BYTES.div_ceil(3) * 4 + 4 {
        return Err(RequestError::Invalid);
    }
    let bytes = decode(&compact)?;
    if bytes.is_empty() || bytes.len() > MAX_RUBRIC_IMAGE_BYTES {
        return Err(RequestError::Invalid);
    }
    let image = if bytes.starts_with(&[0xFF, 0xD8]) {
        parse_jpeg(bytes)?
    } else if bytes.starts_with(PNG_MAGIC) {
        decode_png(&bytes)?
    } else {
        return Err(RequestError::Unsupported);
    };
    if !image.is_valid() {
        return Err(RequestError::Unsupported);
    }
    Ok(image)
}

fn parse_jpeg(bytes: Vec<u8>) -> Result<RubricImage, RequestError> {
    if bytes.len() < 4 || !bytes.ends_with(&[0xFF, 0xD9]) {
        return Err(RequestError::Invalid);
    }
    let mut pos = 2usize;
    while pos < bytes.len() {
        if bytes[pos] != 0xFF {
            return Err(RequestError::Invalid);
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(RequestError::Invalid);
        }
        let marker = bytes[pos];
        pos += 1;
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if pos + 2 > bytes.len() {
            return Err(RequestError::Invalid);
        }
        let seg_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > bytes.len() {
            return Err(RequestError::Invalid);
        }
        if matches!(marker, 0xC0 | 0xC2) {
            if seg_len < 8 {
                return Err(RequestError::Invalid);
            }
            let precision = bytes[pos + 2];
            let height = u32::from(u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]));
            let width = u32::from(u16::from_be_bytes([bytes[pos + 5], bytes[pos + 6]]));
            let components = bytes[pos + 7];
            if precision != 8
                || !matches!(components, 1 | 3)
                || width == 0
                || height == 0
                || width > MAX_RUBRIC_IMAGE_DIMENSION
                || height > MAX_RUBRIC_IMAGE_DIMENSION
            {
                return Err(RequestError::Unsupported);
            }
            return Ok(RubricImage {
                width,
                height,
                data: RubricImageData::Jpeg { components, bytes },
            });
        }
        if (0xC1..=0xCF).contains(&marker) && !matches!(marker, 0xC4 | 0xC8 | 0xCC) {
            return Err(RequestError::Unsupported);
        }
        pos += seg_len;
    }
    Err(RequestError::Unsupported)
}

fn decode_png(bytes: &[u8]) -> Result<RubricImage, RequestError> {
    let limits = png::Limits {
        bytes: MAX_DECODED_IMAGE_BYTES,
    };
    let mut decoder = png::Decoder::new_with_limits(Cursor::new(bytes), limits);
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().map_err(|_| RequestError::Invalid)?;
    let info = reader.info();
    let width = info.width;
    let height = info.height;
    if width == 0
        || height == 0
        || width > MAX_RUBRIC_IMAGE_DIMENSION
        || height > MAX_RUBRIC_IMAGE_DIMENSION
    {
        return Err(RequestError::Unsupported);
    }
    let output_size = reader
        .output_buffer_size()
        .ok_or(RequestError::Unsupported)?;
    if output_size > MAX_DECODED_IMAGE_BYTES {
        return Err(RequestError::Unsupported);
    }
    let mut buf = vec![0u8; output_size];
    let frame = reader
        .next_frame(&mut buf)
        .map_err(|_| RequestError::Invalid)?;
    let pixels = (width as usize)
        .checked_mul(height as usize)
        .ok_or(RequestError::Unsupported)?;
    let data = &buf[..frame.buffer_size()];
    let mut rgb = Vec::with_capacity(pixels * 3);
    let mut alpha = Vec::new();
    match frame.color_type {
        png::ColorType::Rgb => {
            if data.len() != pixels * 3 {
                return Err(RequestError::Invalid);
            }
            rgb.extend_from_slice(data);
        }
        png::ColorType::Rgba => {
            if data.len() != pixels * 4 {
                return Err(RequestError::Invalid);
            }
            alpha.reserve(pixels);
            for chunk in data.as_chunks::<4>().0 {
                rgb.extend_from_slice(&chunk[..3]);
                alpha.push(chunk[3]);
            }
        }
        png::ColorType::Grayscale => {
            if data.len() != pixels {
                return Err(RequestError::Invalid);
            }
            for &g in data {
                rgb.extend_from_slice(&[g, g, g]);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            if data.len() != pixels * 2 {
                return Err(RequestError::Invalid);
            }
            alpha.reserve(pixels);
            for chunk in data.as_chunks::<2>().0 {
                let g = chunk[0];
                rgb.extend_from_slice(&[g, g, g]);
                alpha.push(chunk[1]);
            }
        }
        png::ColorType::Indexed => return Err(RequestError::Invalid),
    }
    let alpha = (!alpha.is_empty() && alpha.iter().any(|&a| a != 255)).then_some(alpha);
    Ok(RubricImage {
        width,
        height,
        data: RubricImageData::Rgb { rgb, alpha },
    })
}
