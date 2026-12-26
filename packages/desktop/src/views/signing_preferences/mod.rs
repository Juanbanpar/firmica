//! Tabbed desktop Signing & Crypto-Agility Preferences UI (`config.toml`).
//!
//! Mirrors AutoFirma's six preference tabs (General, PAdES, CAdES, XAdES, FacturaE,
//! Keystores) while adding crypto-agility controls, an offline-hashed custom policy
//! catalog, explicit proxy configuration, and manual-edit reload/import/export.

mod formats;
mod general;
mod keystore_policies;
mod page;
mod trust_eidas2;

pub use page::SigningPreferences;
