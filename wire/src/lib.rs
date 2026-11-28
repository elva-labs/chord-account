//! The requests, responses and records Chord and the account's sync API
//! exchange. Both sides use these types, so their serialized form is the
//! contract between them and is pinned by the tests.

/// The path prefix of every endpoint this crate describes.
pub const API_VERSION: &str = "v1";
