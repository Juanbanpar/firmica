//! Remote QES / AdES signing provider backed by **CSC API v2.0.0.2** & ETSI TS 119 432.
//!
//! Re-exported from [`firmica_net::csc`] so remote QES works across desktop, server, and
//! mobile targets without requiring `firmica-providers`.

pub use firmica_net::csc::{BlockingCscHashSigner, CscHashSigner, RemoteCscSigningKey};
