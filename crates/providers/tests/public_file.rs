#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use firmica_providers::{
    public_file::PublicCertificateSource, Availability, Credentials, Error, Provider, Registry,
    Selection,
};

const DER: &[u8] = include_bytes!("../../../tests/fixtures/certificates/document-signer.der");

#[test]
fn a_valid_public_certificate_never_opens_a_signing_session() {
    let source = PublicCertificateSource::parse(DER).unwrap();
    let id = source.id().clone();
    let mut registry = Registry::default();
    registry.register(source).unwrap();
    let candidates = registry.discover(&id).unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].identity().certificate_der, DER);
    assert_eq!(candidates[0].availability(), Availability::PublicOnly);
    assert!(candidates[0].capabilities().is_empty());
    assert!(matches!(
        registry.open(Selection::Candidate(&candidates[0]), Credentials::None),
        Err(Error::NotSigningIdentity)
    ));
    let invalid = [DER, &[0]].concat();
    assert!(matches!(
        PublicCertificateSource::parse(&invalid),
        Err(Error::Certificate(_))
    ));
}
