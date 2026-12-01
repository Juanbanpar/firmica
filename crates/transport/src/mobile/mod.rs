//! Deadline-bounded intermediate-server exchange for locally authorized mobile signing.

mod error;
mod network;
mod session;

pub use error::Error;
pub use session::{EndpointPair, MobileSession, SESSION_LIFETIME};
