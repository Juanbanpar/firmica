#![cfg(windows)]

use firmica_providers::{
    windows::{SystemStore, WindowsProvider},
    Availability, Credentials, Error, Provider, Selection,
};

#[test]
fn public_system_stores_are_read_only_sources() {
    for store in [
        SystemStore::AddressBook,
        SystemStore::IntermediateAuthorities,
        SystemStore::Roots,
    ] {
        let mut provider = WindowsProvider::new(store);
        // Some user profiles do not have an address book or intermediate store.
        let candidates = match provider.discover() {
            Ok(candidates) => candidates,
            Err(Error::Unavailable) if store != SystemStore::Roots => continue,
            Err(error) => panic!("read-only Windows store enumeration failed: {error}"),
        };
        for candidate in candidates {
            assert_eq!(candidate.availability(), Availability::PublicOnly);
            assert!(candidate.capabilities().is_empty());
            assert!(matches!(
                provider.open(Selection::Candidate(&candidate), Credentials::None),
                Err(Error::NotSigningIdentity)
            ));
        }
    }
}
