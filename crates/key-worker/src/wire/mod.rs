mod fields;
mod frame;
#[cfg(feature = "keystore")]
pub(crate) mod keystore;
#[cfg(feature = "nss")]
pub(crate) mod nss;
#[cfg(feature = "dnie")]
pub(crate) mod pcsc_dnie;
pub(crate) mod pkcs11;
#[cfg(feature = "keystore")]
pub(crate) mod pkcs8;
mod signing;

pub(crate) use frame::{read_frame, write_frame, HELLO, MAX_REQUEST_BYTES};
#[cfg(any(
    feature = "keystore",
    feature = "pkcs11",
    feature = "nss",
    feature = "dnie"
))]
pub(crate) use frame::{Frame, MAX_REPLY_BYTES};
#[cfg(feature = "keystore")]
pub(crate) use signing::encode_import_error;
#[cfg(feature = "fuzzing")]
pub(crate) use signing::{accepts_signature, IDENTITY, IMPORT_ERROR, SIGNATURE};
#[cfg(any(
    feature = "keystore",
    feature = "pkcs11",
    feature = "nss",
    feature = "dnie"
))]
pub(crate) use signing::{
    decode_identity, decode_sign_request, decode_signature, encode_identity, encode_signature,
    sign_request,
};
pub(crate) use signing::{CLOSE, CLOSED, SIGN, SIGNING_ERROR};
