//! The signatures the API checks: a device certificate against the ASPK, and
//! a rotation statement against the ASPK it replaces. Each is Ed25519,
//! verified strictly.

use chord_account_wire::{DeviceCertificate, Key, RotationStatement, Signature};
use ed25519_dalek::VerifyingKey;

fn verifies(key: &Key, message: &[u8], signature: &Signature) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(key.as_bytes()) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(signature.as_bytes());
    key.verify_strict(message, &signature).is_ok()
}

/// Whether the certificate is signed by the account key whose public half is
/// `aspk`.
pub fn certificate_verifies(certificate: &DeviceCertificate, aspk: &Key) -> bool {
    verifies(aspk, &certificate.signing_bytes(), &certificate.signature)
}

/// Whether the statement is signed by the account key whose public half is
/// `aspk`, the one it replaces.
pub fn statement_verifies(statement: &RotationStatement, aspk: &Key) -> bool {
    verifies(aspk, &statement.signing_bytes(), &statement.signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chord_account_wire::Id;
    use ed25519_dalek::{Signer, SigningKey};

    fn certificate(signer: &SigningKey) -> DeviceCertificate {
        let mut certificate = DeviceCertificate {
            account_id: Id::from([1; 16]),
            device_id: Id::from([2; 16]),
            dsk: Key::from([3; 32]),
            dxk: Key::from([4; 32]),
            created: 1_700_000_000,
            signature: Signature::from([0; 64]),
        };
        let signature = signer.sign(&certificate.signing_bytes());
        certificate.signature = Signature::from(signature.to_bytes());
        certificate
    }

    #[test]
    fn a_certificate_verifies_against_its_signer_only() {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let other = SigningKey::from_bytes(&[8; 32]);
        let aspk = Key::from(signer.verifying_key().to_bytes());
        let certificate = certificate(&signer);
        assert!(certificate_verifies(&certificate, &aspk));
        assert!(!certificate_verifies(
            &certificate,
            &Key::from(other.verifying_key().to_bytes())
        ));
        let mut changed = certificate.clone();
        changed.created += 1;
        assert!(!certificate_verifies(&changed, &aspk));
        assert!(!certificate_verifies(&certificate, &Key::from([0; 32])));
    }

    #[test]
    fn a_statement_verifies_against_the_old_key() {
        let old = SigningKey::from_bytes(&[9; 32]);
        let new = SigningKey::from_bytes(&[10; 32]);
        let mut statement = RotationStatement {
            account_id: Id::from([1; 16]),
            from_epoch: 1,
            to_epoch: 2,
            aspk: Key::from(new.verifying_key().to_bytes()),
            created: 1_700_000_000,
            signature: Signature::from([0; 64]),
        };
        statement.signature = Signature::from(old.sign(&statement.signing_bytes()).to_bytes());
        assert!(statement_verifies(
            &statement,
            &Key::from(old.verifying_key().to_bytes())
        ));
        assert!(!statement_verifies(&statement, &statement.aspk));
    }
}
