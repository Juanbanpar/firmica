use firmica_core::{Review, ReviewState};
use firmica_protocol::ProtocolRequest;

#[test]
fn pending_review_cannot_be_replaced_or_implicitly_approved() {
    let mut review = Review::default();
    assert!(review.receive(ProtocolRequest::parse("afirma://sign?dat=first").unwrap()));
    assert!(!review.receive(ProtocolRequest::parse("afirma://save?dat=second").unwrap()));
    assert_eq!(review.request().unwrap().parameter("dat"), Some("first"));
    review.reject();
    assert_eq!(review.state, ReviewState::Rejected);
    assert!(review.request().is_none());
    review.acknowledge();
    assert_eq!(review.state, ReviewState::Rejected);
    assert!(review.receive(ProtocolRequest::parse("afirma://sign?").unwrap()));
    review.acknowledge();
    assert_eq!(review.state, ReviewState::Unsupported);
    assert!(review.request().is_none());
}

#[test]
fn expiry_releases_the_request_and_does_not_override_a_terminal_decision() {
    let mut review = Review::default();
    review.expire();
    assert_eq!(review.state, ReviewState::Idle);
    assert!(review.receive(ProtocolRequest::parse("afirma://sign?dat=private").unwrap()));
    review.expire();
    assert_eq!(review.state, ReviewState::Expired);
    assert!(review.request().is_none());
    review.reject();
    review.acknowledge();
    assert_eq!(review.state, ReviewState::Expired);

    assert!(review.receive(ProtocolRequest::parse("afirma://save?").unwrap()));
    review.reject();
    review.expire();
    assert_eq!(review.state, ReviewState::Rejected);
    assert!(review.receive(ProtocolRequest::parse("afirma://cosign?").unwrap()));
    review.acknowledge();
    review.expire();
    assert_eq!(review.state, ReviewState::Unsupported);
}
