use crate::SigningPublicKey;

/// Builds the byte strings that are signed, in the layout the design gives:
/// length-prefixed byte strings and big-endian integers.
#[derive(Default)]
pub(crate) struct Signed(Vec<u8>);

impl Signed {
    pub(crate) fn lp(mut self, bytes: &[u8]) -> Self {
        let len = u32::try_from(bytes.len()).expect("a signed field is under 4 GiB");
        self.0.extend_from_slice(&len.to_be_bytes());
        self.0.extend_from_slice(bytes);
        self
    }

    pub(crate) fn raw(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }

    /// The Ed25519 key followed by the ML-DSA-65 key, both raw.
    pub(crate) fn signing_key(self, key: &SigningPublicKey) -> Self {
        self.raw(key.ed25519.as_bytes())
            .raw(key.ml_dsa_65.as_bytes())
    }

    pub(crate) fn u32(self, value: u32) -> Self {
        self.raw(&value.to_be_bytes())
    }

    pub(crate) fn u64(self, value: u64) -> Self {
        self.raw(&value.to_be_bytes())
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }
}
