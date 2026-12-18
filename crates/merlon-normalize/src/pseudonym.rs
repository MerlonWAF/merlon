// SPDX-License-Identifier: Apache-2.0

//! Keyed hashing of identifiers (user ids, IPs) for training data and events.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// Hashes identifiers with HMAC-SHA256 under a key that operators rotate.
///
/// Rotating the key unlinks old records from new ones, which is the point: training
/// data can't be joined back to people after rotation.
#[derive(Clone)]
pub struct Pseudonymizer {
    mac: Hmac<Sha256>,
}

impl std::fmt::Debug for Pseudonymizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pseudonymizer(..)")
    }
}

impl Pseudonymizer {
    /// Creates one from key bytes. HMAC accepts keys of any length.
    pub fn new(key: &[u8]) -> Self {
        // `new_from_slice` only fails for fixed-size key types, never for HMAC.
        let mac = Hmac::<Sha256>::new_from_slice(key)
            .unwrap_or_else(|_| Hmac::<Sha256>::new(&Default::default()));
        Self { mac }
    }

    /// First 16 bytes of the HMAC as 32 hex characters.
    pub fn hash(&self, id: &str) -> String {
        let mut mac = self.mac.clone();
        mac.update(id.as_bytes());
        let out = mac.finalize().into_bytes();
        out.iter().take(16).map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_per_key_and_distinct_across_keys() {
        let a = Pseudonymizer::new(b"key-one");
        let b = Pseudonymizer::new(b"key-two");
        assert_eq!(a.hash("user-1"), a.hash("user-1"));
        assert_ne!(a.hash("user-1"), a.hash("user-2"));
        assert_ne!(a.hash("user-1"), b.hash("user-1"));
        assert_eq!(a.hash("x").len(), 32);
        assert!(!a.hash("203.0.113.9").contains("203"));
    }
}
