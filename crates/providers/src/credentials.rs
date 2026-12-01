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
}
