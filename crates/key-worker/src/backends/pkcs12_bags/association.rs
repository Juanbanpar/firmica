//! Match private keys to certificates and construct bounded public identities.

use super::{Bag, Certificate, Contents, Error, Private, MAX_CERTIFICATES, MAX_ENTRIES};
use crate::KeyStoreEntry;
use firmica_certificates::{signature_algorithm, SoftwareKey};
use firmica_signing::CertificateIdentity;
use openssl::x509::X509VerifyResult;
use std::ptr::NonNull;

pub(super) enum EntryKey {
    Ready(SoftwareKey),
    Locked(NonNull<Bag>),
    Public,
}

pub(super) struct Entry {
    pub(super) metadata: KeyStoreEntry,
    pub(super) key: EntryKey,
}

pub(super) fn pair(contents: Contents) -> Result<Vec<Entry>, Error> {
    let Contents {
        keys, certificates, ..
    } = contents;
    if keys.len() > MAX_ENTRIES || certificates.len() > MAX_ENTRIES {
        return Err(Error::InvalidContainer);
    }
    let mut entries = Vec::new();
    let mut budget = crate::wire::MAX_REPLY_BYTES - 3;
    let mut used = vec![false; certificates.len()];
    let mut locked_ids = std::collections::HashMap::new();
    for key in &keys {
        if let Some(id) = &key.attrs.local_id {
            *locked_ids.entry(id.clone()).or_insert(0) += 1;
        }
    }
    for key in keys {
        let id = key.attrs.local_id.as_deref();
        let selected = match &key.private {
            Private::Open(private) => {
                let explicit_id =
                    |cert: &Certificate| id.is_some() && cert.attrs.local_id.as_deref() == id;
                let has_id = certificates.iter().any(explicit_id);
                unique(&certificates, |cert| {
                    (if has_id {
                        explicit_id(cert)
                    } else {
                        id.is_none() || cert.attrs.local_id.is_none()
                    }) && private.public_eq(&cert.public)
                })?
            }
            Private::Locked(_) => {
                let id = id.ok_or(Error::UnlockFailed)?;
                if locked_ids.get(id) != Some(&1) {
                    return Err(Error::KeyMismatch);
                }
                unique(&certificates, |cert| {
                    cert.attrs.local_id.as_deref() == Some(id)
                })?
            }
        }
        .ok_or(Error::KeyMismatch)?;
        if std::mem::replace(&mut used[selected], true) {
            return Err(Error::KeyMismatch);
        }
        let cert = &certificates[selected];
        let alias = key.attrs.alias.or_else(|| cert.attrs.alias.clone());
        let algorithm = signature_algorithm(&cert.public).ok();
        let identity = CertificateIdentity {
            certificate_der: cert.der.clone(),
            additional_certificates: chain(&certificates, selected)?,
        };
        let key = match (key.private, algorithm) {
            (Private::Open(key), Some(_)) => {
                EntryKey::Ready(SoftwareKey::with_certificate(key, identity.clone())?)
            }
            (Private::Locked(bag), Some(_)) => EntryKey::Locked(bag),
            _ => EntryKey::Public,
        };
        let needs_password = matches!(key, EntryKey::Locked(_));
        append(
            &mut entries,
            &mut budget,
            alias,
            identity,
            algorithm,
            key,
            needs_password,
        )?;
    }
    for (index, cert) in certificates.into_iter().enumerate() {
        if !used[index] {
            append(
                &mut entries,
                &mut budget,
                cert.attrs.alias,
                CertificateIdentity {
                    certificate_der: cert.der,
                    additional_certificates: Vec::new(),
                },
                None,
                EntryKey::Public,
                false,
            )?;
        }
    }
    Ok(entries)
}

fn unique(
    certificates: &[Certificate],
    mut matches: impl FnMut(&Certificate) -> bool,
) -> Result<Option<usize>, Error> {
    let mut candidates = certificates
        .iter()
        .enumerate()
        .filter(|(_, cert)| matches(cert));
    let selected = candidates.next().map(|(index, _)| index);
    if candidates.next().is_some() {
        return Err(Error::KeyMismatch);
    }
    Ok(selected)
}

fn chain(certificates: &[Certificate], leaf: usize) -> Result<Vec<Vec<u8>>, Error> {
    let mut current = &certificates[leaf];
    let mut chain = Vec::new();
    loop {
        if current.cert.issued(&current.cert) == X509VerifyResult::OK
            && current.cert.verify(&current.public).unwrap_or(false)
        {
            break;
        }
        let mut issuer: Option<&Certificate> = None;
        for candidate in certificates {
            if candidate.der == current.der
                || candidate.cert.issued(&current.cert) != X509VerifyResult::OK
            {
                continue;
            }
            if !current.cert.verify(&candidate.public).unwrap_or(false) {
                continue;
            }
            if issuer.is_some_and(|existing| existing.der != candidate.der) {
                return Err(Error::InvalidContainer);
            }
            issuer = Some(candidate);
        }
        let Some(issuer) = issuer else { break };
        if chain.len() == MAX_CERTIFICATES - 1
            || issuer.der == certificates[leaf].der
            || chain.contains(&issuer.der)
        {
            return Err(Error::InvalidContainer);
        }
        chain.push(issuer.der.clone());
        current = issuer;
    }
    Ok(chain)
}

fn append(
    entries: &mut Vec<Entry>,
    budget: &mut usize,
    alias: Option<String>,
    identity: CertificateIdentity,
    algorithm: Option<firmica_signing::SignatureAlgorithm>,
    key: EntryKey,
    needs_password: bool,
) -> Result<(), Error> {
    if entries.len() == MAX_ENTRIES {
        return Err(Error::InvalidContainer);
    }
    let index = entries.len() as u8;
    let alias = alias.unwrap_or_else(|| (u16::from(index) + 1).to_string());
    let size = 8
        + alias.len()
        + 4
        + identity.certificate_der.len()
        + identity
            .additional_certificates
            .iter()
            .map(|cert| 4 + cert.len())
            .sum::<usize>();
    *budget = budget.checked_sub(size).ok_or(Error::InvalidContainer)?;
    entries.push(Entry {
        metadata: KeyStoreEntry {
            index,
            alias,
            identity,
            algorithm,
            needs_password,
        },
        key,
    });
    Ok(())
}
