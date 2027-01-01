//! The account's keys: the first machine's, the rotations, and each
//! device's sealed copy of the account key.

use std::collections::HashSet;

use chord_account_wire::{
    AccountKeys, CreateKeys, DeviceCertificate, ErrorCode, Id, RegisterDevice, RotateKeys,
    SigningPublicKey,
};

use super::{Context, LABEL_BYTES, VERSION_BYTES, check_size};
use crate::auth;
use crate::error::{ApiError, Result};
use crate::feed::{self, FeedChange, MetaUpdate, Write};
use crate::http::Response;
use crate::rate;
use crate::signing;
use crate::store::{self, Attrs, Expr, Range, StoredDevice, StoredKeys};

pub async fn get(ctx: &Context<'_>) -> Result<Response> {
    let account = ctx.account();
    let keys = store::load_keys(ctx.app, &account)
        .await?
        .ok_or_else(no_keys)?;
    let after = ctx.request.query_number("after_epoch")?.unwrap_or(0);
    let mut rotations = Vec::new();
    if let Ok(after) = u32::try_from(after)
        && after < u32::MAX
    {
        let items = store::query_all(
            ctx.app,
            &store::pk(&account),
            &Range::Between(store::rotation_sk(after + 1), store::rotation_sk(u32::MAX)),
            false,
        )
        .await?;
        for item in &items {
            if item.live(ctx.caller.meta.generation)? {
                rotations.push(store::rotation_from_item(account, item)?);
            }
        }
    }
    Response::ok(&AccountKeys {
        aspk: keys.aspk,
        keyring: keys.keyring,
        rotations,
    })
}

/// The first machine's keys and its device, written together.
pub async fn create(ctx: &Context<'_>) -> Result<Response> {
    let request: CreateKeys = ctx.request.json()?;
    check_size("The label", request.device.label.0.len(), LABEL_BYTES)?;
    check_size(
        "The Chord version",
        request.device.chord_version.len(),
        VERSION_BYTES,
    )?;
    check_registration(ctx, &request.device, &request.aspk)?;
    if request.keyring.latest == 0 {
        return Err(ApiError::bad_request("The first epoch is 1."));
    }
    let account = ctx.account();
    let keys = StoredKeys {
        aspk: request.aspk.clone(),
        keyring: request.keyring.clone(),
    };
    let device = StoredDevice::register(&request.device, ctx.now());
    feed::write(ctx.app, &account, &ctx.caller.meta, async |meta| {
        if store::load_keys(ctx.app, &account).await?.is_some() {
            return Err(keys_exist());
        }
        let existing = store::get(
            ctx.app,
            store::key(store::pk(&account), store::device_sk(&device.id)),
        )
        .await?;
        let added = existing.is_none();
        if added && meta.devices >= ctx.app.config.limits.devices {
            return Err(device_limit());
        }
        if ctx.caller.claims.auth_time < meta.signed_out_at {
            return Err(auth::signed_out());
        }
        let mut write = Write::new(());
        write.not_revoked(ctx.app, &account, &device.id, ctx.now())?;
        write.guard(
            feed::put_new(ctx.app, keys.to_item(&account), meta.generation)?,
            keys_exist(),
        );
        write
            .items
            .push(feed::put(ctx.app, device.to_item(&account))?);
        write.meta = MetaUpdate::default()
            .add("devices", i64::from(added))
            .add("devices_version", 1);
        write.changes.push(FeedChange::Keys {
            epoch: keys.epoch(),
        });
        write.changes.push(FeedChange::Device {
            id: device.id,
            removed: false,
        });
        Ok(write)
    })
    .await?;
    Response::json(201, &device.to_wire(account, true))
}

/// Checks a registration is of a machine, names the caller's account and
/// device and is signed by `aspk`.
pub fn check_registration(
    ctx: &Context<'_>,
    registration: &RegisterDevice,
    aspk: &SigningPublicKey,
) -> Result<()> {
    if store::is_phone(registration.platform) {
        return Err(ApiError::bad_request(
            "A phone joins the account through a phone pairing.",
        ));
    }
    let certificate = &registration.certificate;
    if certificate.device_id != ctx.caller.device_id() {
        return Err(ApiError::bad_request(
            "The certificate does not name this device.",
        ));
    }
    check_certificate(&ctx.account(), certificate, aspk)
}

/// Checks a certificate names the account and is signed by `aspk`.
pub fn check_certificate(
    account: &Id,
    certificate: &DeviceCertificate,
    aspk: &SigningPublicKey,
) -> Result<()> {
    if certificate.account_id != *account {
        return Err(ApiError::bad_request(
            "The certificate does not name this account.",
        ));
    }
    if !signing::certificate_verifies(certificate, aspk) {
        return Err(ApiError::bad_request(
            "The certificate is not signed by the account.",
        ));
    }
    Ok(())
}

pub async fn rotate(ctx: &Context<'_>) -> Result<Response> {
    let request: RotateKeys = ctx.request.json()?;
    let account = ctx.account();
    let caller = ctx.caller.device_id();
    let statement = &request.statement;
    feed::write(ctx.app, &account, &ctx.caller.meta, async |meta| {
        let keys = store::load_keys(ctx.app, &account)
            .await?
            .ok_or_else(no_keys)?;
        if request.devices_version != meta.devices_version || statement.from_epoch != keys.epoch() {
            return Err(devices_changed());
        }
        // Each certificate names a device on the account, so more of them
        // than it has devices are refused before any is verified.
        if request.certificates.len() > meta.devices as usize {
            return Err(devices_changed());
        }
        check_rotation(&account, &keys, &request)?;
        let devices = store::load_devices(ctx.app, &account).await?;
        let rotating = devices
            .iter()
            .find(|device| device.id == caller)
            .ok_or_else(feed::device_removed)?;
        let kept = kept_devices(&devices, &request.certificates, caller)?;
        if let Some(proof) = &statement.device_proof
            && (proof.device_id != caller
                || !signing::verifies(
                    &rotating.dsk,
                    &statement.device_signing_bytes(&caller),
                    &proof.signature,
                ))
        {
            return Err(ApiError::bad_request(
                "The rotating device's proof is invalid.",
            ));
        }
        let mut sealed_to = HashSet::new();
        for sealed in &request.sealed {
            if !kept.contains(&sealed.device_id) {
                return Err(ApiError::bad_request(
                    "A key is sealed to a device that is not kept.",
                ));
            }
            if !sealed_to.insert(sealed.device_id) {
                return Err(ApiError::bad_request("A device has two sealed keys."));
            }
        }

        let mut write = Write::new(());
        rate::count_in(
            &mut write,
            ctx.app,
            &account,
            rate::ROTATIONS,
            ctx.app.config.limits.rotations_per_hour,
        )?;
        let new_keys = StoredKeys {
            aspk: statement.aspk.clone(),
            keyring: request.keyring.clone(),
        };
        let pk = store::pk(&account);
        let mut condition = Expr::default();
        let epoch = condition.name("epoch");
        let from = condition.value(store::n(statement.from_epoch));
        write.guard(
            feed::put_if(
                ctx.app,
                new_keys.to_item(&account),
                Some(format!("{epoch} = {from}")),
                condition,
            )?,
            devices_changed(),
        );
        write.guard(
            feed::put_new(
                ctx.app,
                store::rotation_item(&account, statement),
                meta.generation,
            )?,
            devices_changed(),
        );
        for device in &devices {
            if !kept.contains(&device.id) {
                write.items.push(feed::delete_existing(
                    ctx.app,
                    store::key(&pk, store::device_sk(&device.id)),
                )?);
                write.items.push(feed::put(
                    ctx.app,
                    store::revoked_item(&account, &device.id, ctx.now()),
                )?);
                write.changes.push(FeedChange::Device {
                    id: device.id,
                    removed: true,
                });
                continue;
            }
            let sealed = request
                .sealed
                .iter()
                .find(|sealed| sealed.device_id == device.id)
                .map(|sealed| sealed.key.clone());
            if let Some(sealed) = &sealed
                && sealed.epoch != statement.to_epoch
            {
                return Err(ApiError::bad_request(
                    "A sealed key is not for the new epoch.",
                ));
            }
            if sealed.is_none() && device.id != caller {
                return Err(ApiError::bad_request(
                    "Every device kept needs the new key sealed to it.",
                ));
            }
            let certificate = request
                .certificates
                .iter()
                .find(|certificate| certificate.device_id == device.id)
                .ok_or_else(|| ApiError::internal("a kept device has no certificate"))?;
            let mut expr = Expr::default();
            let created = expr.name("created");
            let sealed_name = expr.name("sealed");
            let created_value = expr.value(store::n(certificate.created));
            let mut expression = format!("SET {created} = {created_value}");
            for (name, value) in store::signature_attrs("signature", &certificate.signature) {
                let name = expr.name(&name);
                let value = expr.value(value);
                expression.push_str(&format!(", {name} = {value}"));
            }
            match &sealed {
                Some(sealed) => {
                    let value = expr.value(store::sealed_attr(sealed));
                    expression.push_str(&format!(", {sealed_name} = {value}"));
                }
                // The rotating device holds the new key itself.
                None => expression.push_str(&format!(" REMOVE {sealed_name}")),
            }
            write.items.push(feed::update_existing(
                ctx.app,
                store::key(&pk, store::device_sk(&device.id)),
                expression,
                expr,
            )?);
        }
        let removed: Vec<Id> = devices
            .iter()
            .map(|device| device.id)
            .filter(|id| !kept.contains(id))
            .collect();
        write.meta = MetaUpdate::default()
            .add("devices", -(removed.len() as i64))
            .add("devices_version", 1);
        write.changes.insert(
            0,
            FeedChange::Keys {
                epoch: statement.to_epoch,
            },
        );
        write.ends = removed;
        Ok(write)
    })
    .await?;
    Response::ok(&AccountKeys {
        aspk: statement.aspk.clone(),
        keyring: request.keyring.clone(),
        rotations: vec![statement.clone()],
    })
}

/// Checks the statement and the keyring against the keys it replaces.
fn check_rotation(account: &Id, keys: &StoredKeys, request: &RotateKeys) -> Result<()> {
    let statement = &request.statement;
    if statement.account_id != *account {
        return Err(ApiError::bad_request(
            "The statement does not name this account.",
        ));
    }
    if statement.to_epoch != statement.from_epoch.saturating_add(1)
        || request.keyring.latest != statement.to_epoch
    {
        return Err(ApiError::bad_request(
            "The rotation moves to the next epoch and the keyring is at it.",
        ));
    }
    if !signing::statement_verifies(statement, &keys.aspk) {
        return Err(ApiError::bad_request(
            "The statement is not signed by the account's current key.",
        ));
    }
    let new_key = signing::Verifier::new(&statement.aspk);
    for certificate in &request.certificates {
        if certificate.account_id != *account
            || !new_key.verifies(&certificate.signing_bytes(), &certificate.signature)
        {
            return Err(ApiError::bad_request(
                "A certificate is not signed by the new key.",
            ));
        }
    }
    Ok(())
}

/// The devices the new certificates keep. Each names a device on the
/// account with the keys it registered with, once, and the caller is one.
fn kept_devices(
    devices: &[StoredDevice],
    certificates: &[DeviceCertificate],
    caller: Id,
) -> Result<HashSet<Id>> {
    let mut kept = HashSet::new();
    for certificate in certificates {
        let Some(device) = devices.iter().find(|d| d.id == certificate.device_id) else {
            return Err(devices_changed());
        };
        if device.dsk != certificate.dsk || device.dxk != certificate.dxk {
            return Err(ApiError::bad_request(
                "A certificate changes a device's keys.",
            ));
        }
        if !kept.insert(certificate.device_id) {
            return Err(ApiError::bad_request("A device is certified twice."));
        }
    }
    if !kept.contains(&caller) {
        return Err(ApiError::bad_request("The rotating device keeps itself."));
    }
    Ok(kept)
}

pub fn sealed_key(ctx: &Context<'_>) -> Result<Response> {
    let sealed = ctx
        .caller
        .device()?
        .sealed
        .as_ref()
        .ok_or_else(|| ApiError::not_found("This device holds no sealed key."))?;
    Response::ok(sealed)
}

fn keys_exist() -> ApiError {
    ApiError::new(ErrorCode::KeysExist, "The account has keys already.")
}

pub fn no_keys() -> ApiError {
    ApiError::new(ErrorCode::NoKeys, "The account has no keys yet.")
}

fn devices_changed() -> ApiError {
    ApiError::new(
        ErrorCode::DevicesChanged,
        "The devices or the keys changed since they were read.",
    )
}

pub fn device_limit() -> ApiError {
    ApiError::quota_exceeded("The account has as many devices as it may.")
}
