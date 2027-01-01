# firmica-core

Shared application domain crate for Firmica's desktop, mobile, and web frontends:

- AutoFirma invocation review and session consent-binding state machine.
- Cross-platform unified `AppPreferences` schema (`preferences` module, WASM-safe).
- Optional (`signing` feature) re-exports of `firmica-engine` signing and verification APIs.

For standalone library integration without application workflow state, prefer `firmica-engine`,
`firmica-validation`, and `firmica-net` directly.

## License

EUPL-1.2
