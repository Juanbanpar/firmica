use der::{
    asn1::{AnyRef, ObjectIdentifier, OctetStringRef},
    Sequence,
};

pub(crate) const PBES2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13");
pub(crate) const PBKDF2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12");

#[derive(Sequence)]
pub(crate) struct Algorithm<'a> {
    pub oid: ObjectIdentifier,
    pub parameters: Option<AnyRef<'a>>,
}

#[derive(Sequence)]
pub(crate) struct Pbes2<'a> {
    pub derivation: Algorithm<'a>,
    pub cipher: Algorithm<'a>,
}

#[derive(Sequence)]
pub(crate) struct Pbkdf2<'a> {
    pub salt: OctetStringRef<'a>,
    pub iterations: u32,
    pub key_length: Option<u16>,
    pub prf: Option<Algorithm<'a>>,
}
