//! Short-lived, one-time pairing credentials for a future authenticated
//! remote bridge. This module deliberately contains no network listener or
//! persistence: the desktop host owns one registry in memory, so pending
//! codes and issued device credentials disappear when that host stops.
//!
//! A pairing code is shown only by the trusted desktop UI. A remote client
//! exchanges it once for a high-entropy device token; the code itself is
//! never a bearer credential for MCP requests.

use std::time::{Duration, Instant};

use crate::link::{new_token, same_token};

/// Pairing codes expire quickly and are single-use.
const CODE_LIFETIME: Duration = Duration::from_secs(5 * 60);
/// A 64-bit random hexadecimal code, suitable for entry or QR encoding.
/// The public relay must still rate-limit exchanges; this code is not a password.
const CODE_CHARS: usize = 16;

/// A code to display in the trusted Fanimate window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingCode {
    pub code: String,
    pub expires_in_seconds: u64,
}

struct Pending {
    code: String,
    device_token: String,
    expires_at: Instant,
}

/// In-memory one-time pairing state. Keep one registry per running desktop
/// host; never share it between users, projects, or app instances.
#[derive(Default)]
pub struct PairingRegistry {
    pending: Vec<Pending>,
}

impl PairingRegistry {
    /// Create a new code and its corresponding high-entropy device token.
    /// The caller must display the code only after explicit user consent.
    pub fn create(&mut self) -> Result<PairingCode, String> {
        self.expire();
        let entropy = new_token()?;
        let code = entropy[..CODE_CHARS].to_owned();
        let device_token = new_token()?;
        self.pending.push(Pending {
            code: code.clone(),
            device_token,
            expires_at: Instant::now() + CODE_LIFETIME,
        });
        Ok(PairingCode {
            code,
            expires_in_seconds: CODE_LIFETIME.as_secs(),
        })
    }

    /// Exchange a displayed code for a device token. A successful exchange
    /// consumes the code. The HTTPS relay must rate-limit failed exchanges
    /// per client/IP; this in-memory registry deliberately has no caller identity.
    pub fn exchange(&mut self, supplied: &str) -> Option<String> {
        self.expire();
        let mut matched = None;
        for (index, pending) in self.pending.iter().enumerate() {
            if same_token(supplied, &pending.code) {
                matched = Some(index);
            }
        }
        matched.map(|index| self.pending.swap_remove(index).device_token)
    }

    /// Revoke all outstanding pairing codes. Issued device tokens are owned
    /// by the caller and must be revoked in its authenticated-device store.
    pub fn revoke_pending(&mut self) {
        self.pending.clear();
    }

    /// Remove expired codes.
    pub fn expire(&mut self) {
        let now = Instant::now();
        self.pending.retain(|pending| pending.expires_at > now);
    }

    #[cfg(test)]
    fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_random_single_use_and_returns_a_separate_device_token() {
        let mut registry = PairingRegistry::default();
        let first = registry.create().unwrap();
        let second = registry.create().unwrap();
        assert_eq!(first.code.len(), CODE_CHARS);
        assert!(first.code.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(first.code, second.code);

        let token = registry.exchange(&first.code).expect("valid code");
        assert_eq!(token.len(), 32);
        assert_ne!(token, first.code);
        assert!(registry.exchange(&first.code).is_none(), "code is single-use");
        assert_eq!(registry.pending_len(), 1);
    }

    #[test]
    fn an_invalid_code_does_not_consume_a_valid_code() {
        let mut registry = PairingRegistry::default();
        let issued = registry.create().unwrap();
        assert!(registry.exchange("not-a-valid-code").is_none());
        assert_eq!(registry.pending_len(), 1);
        assert!(registry.exchange(&issued.code).is_some());
    }

    #[test]
    fn pending_codes_can_be_revoked() {
        let mut registry = PairingRegistry::default();
        registry.create().unwrap();
        registry.create().unwrap();
        registry.revoke_pending();
        assert_eq!(registry.pending_len(), 0);
    }
}
