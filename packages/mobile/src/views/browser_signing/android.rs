use super::NativeError;
use crate::android::signing::{Action, Activity, AndroidKey, Failure, Reply};
use firmica_core::signing::SigningReview;
use firmica_signing::SigningKey;
use firmica_transport::mobile::MobileSession;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

pub(super) type Identity = AndroidKey;

#[derive(Default)]
pub(super) struct Authorization {
    cancelled: Arc<AtomicBool>,
}

impl Authorization {
    pub(super) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub(super) async fn sign(
        &self,
        mut key: Identity,
        review: SigningReview,
        session: Arc<MobileSession>,
        spanish: bool,
    ) -> Result<(Vec<u8>, Vec<u8>), NativeError> {
        let activity = Activity::current().ok_or(NativeError::Failed)?;
        let cancelled = Arc::clone(&self.cancelled);
        session.check_active().map_err(|_| NativeError::Failed)?;
        key.authorize(spanish).await.map_err(|error| match error {
            Failure::Cancelled => NativeError::Cancelled,
            _ => NativeError::Failed,
        })?;
        session.check_active().map_err(|_| NativeError::Failed)?;
        let leaf = key.identity().certificate_der.clone();
        key.begin_signing(cancelled.clone());
        let signature = tokio::task::spawn_blocking(move || review.approve().sign(&mut key))
            .await
            .map_err(|_| NativeError::Failed)?
            .map_err(|_| NativeError::Failed)?;
        session.check_active().map_err(|_| NativeError::Failed)?;
        if !activity.active() || cancelled.load(Ordering::Acquire) {
            return Err(NativeError::Cancelled);
        }
        Ok((leaf, signature))
    }
}

pub(super) async fn select(managed: bool, spanish: bool) -> Result<Identity, ()> {
    let act = Activity::current().ok_or(())?;
    let action = if managed {
        Action::ManagedIdentities {
            delete: false,
            spanish,
        }
    } else {
        Action::ChooseIdentity
    };
    match act.request(action).await {
        Ok(Reply::Identity(identity)) => Ok(identity),
        _ => Err(()),
    }
}
