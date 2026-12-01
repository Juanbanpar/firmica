use super::NativeError;
use firmica_core::signing::SigningReview;
use firmica_signing::SigningKey;
use firmica_transport::mobile::MobileSession;
use mobile::ios::{documents::DeviceAuthorization, StoredSigningIdentity};
use std::sync::{Arc, Mutex};

pub(super) type Identity = StoredSigningIdentity;

#[derive(Default)]
pub(super) struct Authorization {
    context: Mutex<Option<Arc<DeviceAuthorization>>>,
}

impl Authorization {
    pub(super) fn cancel(&self) {
        if let Some(context) = self.context.lock().unwrap().take() {
            context.cancel();
        }
    }

    pub(super) async fn sign(
        &self,
        key: Identity,
        review: SigningReview,
        session: Arc<MobileSession>,
        spanish: bool,
    ) -> Result<(Vec<u8>, Vec<u8>), NativeError> {
        session.check_active().map_err(|_| NativeError::Failed)?;
        let context = Arc::new(DeviceAuthorization::new(spanish).ok_or(NativeError::Failed)?);
        self.context.lock().unwrap().replace(context.clone());
        let outcome = tokio::task::spawn_blocking(move || {
            if !context.authorize() {
                return Err(NativeError::Cancelled);
            }
            session.check_active().map_err(|_| NativeError::Failed)?;
            let leaf = key.identity().certificate_der.clone();
            let signature = review
                .approve()
                .sign(&mut key.with_authorization(&context))
                .map_err(|_| NativeError::Failed)?;
            Ok((leaf, signature))
        })
        .await;
        self.cancel();
        outcome.map_err(|_| NativeError::Failed)?
    }
}

pub(super) async fn list() -> Result<Vec<(String, Identity)>, ()> {
    tokio::task::spawn_blocking(crate::views::signing::load_identities)
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}
