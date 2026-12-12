//! Throwaway: what the relay spike's functions and its bench share.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

/// The made-up accounts the spike's table holds.
pub const TEST_ACCOUNTS: [&str; 2] = ["A", "B"];

/// Devices each made-up account has registered.
pub const TEST_DEVICES: usize = 32;

fn id(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    URL_SAFE_NO_PAD.encode(&digest[..16])
}

/// A made-up account's id, as the 22-character base64url form.
pub fn test_account(name: &str) -> String {
    id(&format!("chord relay spike account {name}"))
}

/// A made-up account's device's id.
pub fn test_device(account: &str, n: usize) -> String {
    id(&format!("chord relay spike device {account} {n}"))
}
