#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use firmica_providers::{
    pkcs8::{Pkcs8Certificates, Pkcs8Provider},
    Credentials, Error, IdentityReference, Registry, Selection,
};
use secrecy::SecretBox;

#[test]
fn pkcs8_explicit_import_checks_reference_and_credentials_before_unlocking() {
    // These synthetic bytes are never parsed and the worker path cannot start.
    let provider = Pkcs8Provider::new(
        "nonexistent-test-worker".into(),
        SecretBox::new(Box::new(vec![1, 2, 3])),
        Pkcs8Certificates {
            leaf: vec![1],
            additional: Vec::new(),
        },
    )
    .unwrap();
    let reference = provider.reference().clone();
    let id = reference.provider();
    let mut registry = Registry::default();
    registry.register(provider).unwrap();
    assert!(registry.discover(id).unwrap().is_empty());

    let other_file = IdentityReference::new(id.clone(), vec![0]);
    assert!(matches!(
        registry.open(
            Selection::Import(&other_file),
            Credentials::Password("test".into())
        ),
        Err(Error::StaleIdentity)
    ));
    assert!(matches!(
        registry.open(Selection::Import(&reference), Credentials::None),
        Err(Error::AuthenticationRequired)
    ));
    assert_eq!(registry.providers().collect::<Vec<_>>(), [(id, true)]);
}
