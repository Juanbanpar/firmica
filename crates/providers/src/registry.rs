use crate::{
    Authentication, Availability, CertificateCandidate, Credentials, Error, Provider, ProviderId,
    Selection, SigningSession,
};
use std::collections::HashSet;

/// Locally configured providers. A registry does not hold active signing sessions.
#[derive(Default)]
pub struct Registry {
    providers: Vec<Box<dyn Provider>>,
}

impl Registry {
    /// Register one provider source.
    ///
    /// # Errors
    /// Rejects duplicate source identifiers.
    pub fn register(&mut self, provider: impl Provider + 'static) -> Result<(), Error> {
        if self
            .providers
            .iter()
            .any(|existing| existing.id() == provider.id())
        {
            return Err(Error::DuplicateProvider);
        }
        self.providers.push(Box::new(provider));
        Ok(())
    }

    /// Registered identifiers in registration order, without probing availability.
    pub fn provider_ids(&self) -> impl Iterator<Item = &ProviderId> {
        self.providers.iter().map(|provider| provider.id())
    }

    /// Registered identifiers and availability, in registration order.
    pub fn providers(&self) -> impl Iterator<Item = (&ProviderId, bool)> {
        self.providers
            .iter()
            .map(|provider| (provider.id(), provider.is_available()))
    }

    /// Enumerate public candidates from one available source.
    ///
    /// # Errors
    /// Fails for unavailable providers, backend errors, foreign references or
    /// duplicate references. Duplicate display names are allowed.
    pub fn discover(&self, id: &ProviderId) -> Result<Vec<CertificateCandidate>, Error> {
        self.discover_if_active(id, &|| false)
    }

    /// Discover while observing cancellation, withholding late responses.
    ///
    /// # Errors
    /// Includes discovery failures and cancellation.
    pub fn discover_if_active(
        &self,
        id: &ProviderId,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<CertificateCandidate>, Error> {
        let provider = self
            .providers
            .iter()
            .find(|provider| provider.id() == id && provider.is_available())
            .ok_or(Error::Unavailable)?;
        let candidates = provider.discover_if_active(cancelled)?;
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let mut references = HashSet::new();
        for candidate in &candidates {
            let reference = candidate.reference();
            if reference.provider() != id {
                return Err(Error::StaleIdentity);
            }
            if !references.insert(reference) {
                return Err(Error::AmbiguousIdentity);
            }
        }
        Ok(candidates)
    }

    /// Open the selected identity after explicit user action.
    ///
    /// # Errors
    /// Rejects unavailable or public-only identities, selection mismatches, and
    /// keys with no usable capabilities. Backend and authentication failures are
    /// returned to the caller. Cleanup failure takes precedence over rejection
    /// after an opened key is received.
    pub fn open(
        &mut self,
        selection: Selection<'_>,
        credentials: Credentials,
    ) -> Result<SigningSession, Error> {
        self.open_if_active(selection, credentials, &|| false)
    }

    /// Open while observing cancellation, closing a late key before returning.
    ///
    /// # Errors
    /// Includes selection, authentication, cleanup failures and cancellation.
    pub fn open_if_active(
        &mut self,
        selection: Selection<'_>,
        credentials: Credentials,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<SigningSession, Error> {
        let reference = selection.reference();
        let provider = self
            .providers
            .iter_mut()
            .find(|provider| provider.id() == reference.provider() && provider.is_available())
            .ok_or(Error::Unavailable)?;
        let (expected, authentication) = match selection {
            Selection::Candidate(candidate) => {
                match candidate.availability() {
                    Availability::PublicOnly => return Err(Error::NotSigningIdentity),
                    Availability::Unavailable => return Err(Error::Unavailable),
                    Availability::Available | Availability::Locked => {}
                }
                (Some(candidate.identity()), candidate.authentication())
            }
            Selection::Import(_) => {
                let authentication = match &credentials {
                    Credentials::None => Authentication::None,
                    Credentials::Password(_) => Authentication::Password,
                    Credentials::Token { .. } => Authentication::Pin,
                };
                (None, authentication)
            }
        };
        let mut key = provider.open_if_active(selection, credentials, cancelled)?;
        if cancelled() {
            key.close()?;
            return Err(Error::Cancelled);
        }
        let candidate = key.revalidate(reference).and_then(|()| {
            let candidate = CertificateCandidate::new(
                reference.clone(),
                key.identity().clone(),
                key.capabilities().to_vec(),
                authentication,
                Availability::Available,
            );
            if expected.is_some_and(|identity| identity != candidate.identity()) {
                return Err(Error::StaleIdentity);
            }
            if candidate.capabilities().is_empty() {
                return Err(Error::NotSigningIdentity);
            }
            Ok(candidate)
        });
        match candidate {
            Ok(_) if cancelled() => {
                key.close()?;
                Err(Error::Cancelled)
            }
            Ok(candidate) => Ok(SigningSession::new(candidate, key)),
            Err(error) => {
                key.close()?;
                Err(error)
            }
        }
    }
}
