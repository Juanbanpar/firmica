use super::{network, Error};
use crate::proxy::ProxyConfig;
use firmica_protocol::{
    mobile::{Delivery, MobileInvocation, Servlet, SigningPayload, MAX_RETRIEVAL_BYTES},
    signing::SignRequest,
};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::{
    sync::Mutex,
    time::{timeout_at, Instant},
};
use tokio_util::sync::CancellationToken;

/// Lifetime of an invocation from local receipt, matching the unextended
/// polling window of the pinned AutoScript mobile service.
pub const SESSION_LIFETIME: Duration = Duration::from_secs(60);
const OPERATION_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_ACKNOWLEDGEMENT_BYTES: usize = 128;

/// Exact servlet locations granted by local configuration or explicit user
/// authorization. Neither location represents an authenticated website origin.
pub struct EndpointPair {
    storage: Servlet,
    retrieval: Option<Servlet>,
}

impl EndpointPair {
    /// Construct the pair from the exact destinations authorized by the user.
    pub fn new(storage: Servlet, retrieval: Servlet) -> Self {
        Self {
            storage,
            retrieval: Some(retrieval),
        }
    }

    /// Authorize only the storage servlet for an inline request.
    pub fn storage_only(storage: Servlet) -> Self {
        Self {
            storage,
            retrieval: None,
        }
    }
}

/// An endpoint-authorized invocation and its original monotonic deadline.
pub struct MobileSession {
    invocation: Arc<MobileInvocation>,
    expires: Instant,
    cancelled: CancellationToken,
    delivery: Mutex<DeliveryState>,
    proxy: Option<ProxyConfig>,
    proxied_client: Option<reqwest::Client>,
}

enum DeliveryState {
    Awaiting,
    Attempted(Arc<Delivery>),
    Complete,
}

impl MobileSession {
    /// Bind the invocation to an independently approved endpoint pair.
    /// Calling this function does not contact a server or authorize signing.
    ///
    /// # Errors
    /// Fails for expired requests or endpoints outside the approved pair.
    pub fn authorize(
        invocation: MobileInvocation,
        endpoints: &EndpointPair,
        received: std::time::Instant,
    ) -> Result<Self, Error> {
        if invocation.storage() != &endpoints.storage
            || matches!(invocation.payload(), SigningPayload::Indirect(source)
                if Some(source.servlet()) != endpoints.retrieval.as_ref())
        {
            return Err(Error::Endpoint);
        }
        let session = Self {
            invocation: Arc::new(invocation),
            expires: Instant::from_std(received) + SESSION_LIFETIME,
            cancelled: CancellationToken::new(),
            delivery: Mutex::new(DeliveryState::Awaiting),
            proxy: None,
            proxied_client: None,
        };
        session.check_active()?;
        Ok(session)
    }

    /// Attach an explicit user-configured HTTP/HTTPS proxy for this session's
    /// outbound servlet requests. Never reads ambient environment variables.
    pub fn with_proxy(mut self, proxy: Option<ProxyConfig>) -> Self {
        self.proxied_client = proxy
            .as_ref()
            .and_then(|cfg| network::build_proxied_client(cfg).ok());
        self.proxy = proxy;
        self
    }

    /// The bound request and its inline parameters or retrieval instruction.
    pub fn invocation(&self) -> &MobileInvocation {
        &self.invocation
    }

    /// Original monotonic deadline for native signing and result delivery.
    pub fn deadline(&self) -> Instant {
        self.expires
    }

    /// Invalidate this session and stop local retrieval or delivery. An HTTP
    /// response may already have reached the server when cancellation occurs.
    pub fn cancel(&self) {
        self.cancelled.cancel();
    }

    /// Rejects cancellation or expiration before review and delivery.
    pub fn check_active(&self) -> Result<(), Error> {
        if self.cancelled.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= self.expires {
            return Err(Error::Expired);
        }
        Ok(())
    }

    /// Fetch and decode the indirect input before presenting a signing review.
    /// The decoded request must match the original session and endpoints.
    ///
    /// # Errors
    /// Fails on inline requests, invalid data, timeouts or connection failure.
    pub async fn retrieve(&self) -> Result<SignRequest, Error> {
        let SigningPayload::Indirect(source) = self.invocation.payload() else {
            return Err(Error::Binding);
        };
        let fields = [("op", "get"), ("v", "1_0"), ("id", source.file().as_str())];
        self.run(async {
            let body = network::exchange(
                source.servlet().url(),
                &fields,
                MAX_RETRIEVAL_BYTES,
                self.proxy.as_ref(),
                self.proxied_client.as_ref(),
            )
            .await?;
            let invocation = Arc::clone(&self.invocation);
            tokio::task::spawn_blocking(move || invocation.decode_retrieved(&body))
                .await
                .map_err(|_| Error::Response)?
                .map_err(Error::Protocol)
        })
        .await
    }

    /// Deliver a verified result, cancellation or error to the original session.
    /// An explicit retry must reuse the same result after an unsuccessful exchange.
    /// The servlet's acknowledgement does not prove the browser received it.
    ///
    /// # Errors
    /// Fails if the result changes, belongs to another session, was already
    /// acknowledged, or the exchange fails.
    pub async fn deliver(&self, delivery: Arc<Delivery>) -> Result<(), Error> {
        self.deliver_with(delivery, |delivery| async move {
            let fields = [
                ("op", "put"),
                ("v", "1_0"),
                ("id", delivery.session().as_str()),
                ("dat", delivery.message()),
            ];
            let response = network::exchange(
                delivery.servlet().url(),
                &fields,
                MAX_ACKNOWLEDGEMENT_BYTES,
                self.proxy.as_ref(),
                self.proxied_client.as_ref(),
            )
            .await?;
            match response.as_slice() {
                b"OK" | b"OK\n" | b"OK\r\n" => Ok(()),
                _ => Err(Error::Response),
            }
        })
        .await
    }

    async fn deliver_with<F: Future<Output = Result<(), Error>>>(
        &self,
        delivery: Arc<Delivery>,
        send: impl FnOnce(Arc<Delivery>) -> F,
    ) -> Result<(), Error> {
        self.check_active()?;
        if delivery.session() != self.invocation.session()
            || delivery.servlet() != self.invocation.storage()
        {
            return Err(Error::Binding);
        }

        let mut state = self.delivery.lock().await;
        self.check_active()?;
        match &*state {
            DeliveryState::Complete => return Err(Error::Completed),
            DeliveryState::Attempted(previous) if !Arc::ptr_eq(previous, &delivery) => {
                return Err(Error::Binding);
            }
            DeliveryState::Awaiting => {
                *state = DeliveryState::Attempted(Arc::clone(&delivery));
            }
            DeliveryState::Attempted(_) => {}
        }
        self.run(send(delivery)).await?;
        *state = DeliveryState::Complete;
        Ok(())
    }

    async fn run<T>(&self, operation: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
        self.check_active()?;
        let deadline = self.expires.min(Instant::now() + OPERATION_TIMEOUT);
        tokio::select! {
            biased;
            () = self.cancelled.cancelled() => Err(Error::Cancelled),
            result = timeout_at(deadline, operation) => {
                self.check_active()?;
                result.map_err(|_| Error::Timeout)?
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};

    fn invocation(session: &str) -> MobileInvocation {
        let cipher = STANDARD.encode(
            serde_json::json!({
                "algo": "AES",
                "key": STANDARD.encode([1u8; 32]),
                "iv": STANDARD.encode([2u8; 16])
            })
            .to_string(),
        );
        let mut url = url::Url::parse("afirma://sign").unwrap();
        url.query_pairs_mut()
            .append_pair("jvc", "4")
            .append_pair("stservlet", "https://signature.example/store")
            .append_pair("rtservlet", "https://signature.example/read")
            .append_pair("fileid", "document123")
            .append_pair("rid", session)
            .append_pair("cipher", &cipher);
        MobileInvocation::parse(url.as_str()).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn authorization_binds_destinations_session_cancellation_and_expiry() {
        let storage = Servlet::parse("https://signature.example/store").unwrap();
        let accepted = Servlet::parse("https://signature.example/read").unwrap();
        let wrong = Servlet::parse("https://signature.example/different").unwrap();
        let received = Instant::now().into_std();
        assert!(matches!(
            MobileSession::authorize(
                invocation("first123"),
                &EndpointPair::new(storage.clone(), wrong),
                received
            ),
            Err(Error::Endpoint)
        ));
        let pair = EndpointPair::new(storage, accepted);
        let session = MobileSession::authorize(invocation("first123"), &pair, received).unwrap();
        let foreign = invocation("other123").encode_cancellation();
        assert_eq!(
            session.deliver(Arc::new(foreign)).await,
            Err(Error::Binding)
        );

        let cancellation = session.invocation().encode_cancellation();
        session.cancel();
        assert_eq!(
            session.deliver(Arc::new(cancellation)).await,
            Err(Error::Cancelled)
        );

        tokio::time::advance(SESSION_LIFETIME).await;
        assert!(matches!(
            MobileSession::authorize(invocation("first123"), &pair, received),
            Err(Error::Expired)
        ));
    }

    #[tokio::test]
    async fn a_failed_delivery_can_retry_only_the_original_result() {
        let pair = EndpointPair::new(
            Servlet::parse("https://signature.example/store").unwrap(),
            Servlet::parse("https://signature.example/read").unwrap(),
        );
        let active =
            MobileSession::authorize(invocation("first123"), &pair, Instant::now().into_std())
                .unwrap();
        let original = Arc::new(
            active
                .invocation()
                .encode_signature(b"synthetic certificate", b"signature")
                .unwrap(),
        );
        let other = Arc::new(active.invocation().encode_cancellation());
        assert_eq!(
            active
                .deliver_with(original.clone(), |_| async { Err(Error::Connection) })
                .await,
            Err(Error::Connection)
        );
        assert_eq!(
            active
                .deliver_with(other, |_| async {
                    panic!("a different result reached the network")
                })
                .await,
            Err(Error::Binding)
        );
        active
            .deliver_with(original.clone(), |message| async move {
                assert!(message.message().contains('|'));
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(
            active
                .deliver_with(original, |_| async {
                    panic!("an acknowledged result reached the network")
                })
                .await,
            Err(Error::Completed)
        );
    }
}
