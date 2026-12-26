mod fields;
mod frame;
pub(crate) mod keystore;
pub(crate) mod nss;
pub(crate) mod pcsc_dnie;
pub(crate) mod pkcs11;
pub(crate) mod pkcs8;
mod signing;

pub(crate) use frame::{read_frame, write_frame, Frame, HELLO, MAX_REPLY_BYTES, MAX_REQUEST_BYTES};
#[cfg(feature = "fuzzing")]
pub(crate) use signing::{accepts_signature, IDENTITY, IMPORT_ERROR, SIGNATURE};
pub(crate) use signing::{
    decode_identity, decode_sign_request, decode_signature, encode_identity, encode_import_error,
    encode_signature, sign_request, CLOSE, CLOSED, SIGN, SIGNING_ERROR,
};
