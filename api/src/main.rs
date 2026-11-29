//! The account's sync API. Its endpoints are described in the design; each
//! request and response is a type from the wire crate.

fn main() {
    println!("chord-account-api {}", chord_account_wire::API_VERSION);
}
