//! Invocation review, local signing approval, and offline signature verification.
//!
//! Independent of Dioxus. Browser invocation review never authorizes a signature.
//! Enable the `signing` feature for document review, approval, encoding, and
//! offline verification (`signing` and `verification` modules).

/// Unified cross-platform user preferences schema (Desktop TOML, Mobile JSON, Web storage).
pub mod preferences;
#[cfg(feature = "signing")]
pub mod signing;
#[cfg(feature = "signing")]
pub mod verification;

mod invocation;

pub use invocation::{Inbox, IncomingReview, Review, ReviewOutcome, ReviewState};
