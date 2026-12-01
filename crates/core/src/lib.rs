//! Invocation review and explicit local signing approval, independent of Dioxus.
//! Browser invocation review never authorizes a signature.
//! Enable `signing` for document review, approval and encoding.

#[cfg(feature = "signing")]
pub mod signing;

mod invocation;

pub use invocation::{Inbox, IncomingReview, Review, ReviewOutcome, ReviewState};
