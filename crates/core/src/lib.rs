//! Invocation review, local signing approval, and offline signature verification.
//!
//! Independent of Dioxus. Browser invocation review never authorizes a signature.
//! Enable the `signing` feature for document review, approval, encoding, and
//! offline verification (`signing` and `verification` modules).

#[cfg(feature = "signing")]
pub mod signing;
#[cfg(feature = "signing")]
pub mod verification;

mod invocation;

pub use invocation::{Inbox, IncomingReview, Review, ReviewOutcome, ReviewState};
