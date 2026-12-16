use std::fmt;

use serde::{Deserialize, Serialize};

use crate::signing::Signed;
use crate::{Fixed, HybridSignature, Id};

/// `POST /v1/device-tickets`, made without a token by a device that holds
/// no refresh token, a phone, to get a ticket the issuer takes for an
/// access token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestDeviceTicket {
    pub account_id: Id,
    pub device_id: Id,
    /// The device's clock, which must be within two minutes of the API's.
    pub time: u64,
    /// By both halves of the device signing key, over
    /// [`RequestDeviceTicket::signing_bytes`].
    pub signature: HybridSignature,
}

impl RequestDeviceTicket {
    /// The bytes the signature is over.
    pub fn signing_bytes(&self) -> Vec<u8> {
        Signed::default()
            .lp(b"chord device token v1")
            .lp(self.account_id.as_bytes())
            .lp(self.device_id.as_bytes())
            .u64(self.time)
            .finish()
    }
}

/// The answer to `POST /v1/device-tickets`: a ticket that works once, at
/// the issuer, until `expires`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceTicket {
    pub ticket: Fixed<32>,
    pub expires: u64,
}

/// The ticket is redeemed for an access token, so it is not printed.
impl fmt::Debug for DeviceTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { ticket: _, expires } = self;
        f.debug_struct("DeviceTicket")
            .field("ticket", &"..")
            .field("expires", expires)
            .finish()
    }
}
