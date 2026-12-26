use secrecy::SecretString;

/// Credentials obtained through explicit user action. Discovery uses public metadata.
pub enum Credentials {
    /// No application-supplied credential, including provider-managed authentication.
    None,
    /// A file or store password.
    Password(SecretString),
    /// Token authentication input.
    Token {
        /// PIN for the token user.
        user: SecretString,
        /// PIN for a context-specific authentication step, when required.
        context: Option<SecretString>,
    },
    /// Direct PC/SC Spanish DNIe / ISO 7816-4 authentication input.
    PcscDnie {
        /// Card PIN.
        pin: SecretString,
        /// Optional 6-digit Card Access Number (CAN) required for contactless NFC PACE cards.
        can: Option<SecretString>,
    },
}
