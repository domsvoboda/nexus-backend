//! Authorization and source binding for normal encrypted local installation.
use crate::{
    bundle_operation::Cancellation,
    store_bundle::{Account, SelectedAccount},
    store_delivery::{Binding, Result},
};
use eappx::keys::{KeyCollection, KeyId};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};

pub(crate) fn snapshot(
    source: &Path,
    target: &Path,
    binding: &Binding,
    control: &Cancellation,
) -> Result<()> {
    let mut source = File::open(source).map_err(|_| "local-archive-unavailable")?;
    if !source
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() == binding.provenance.size)
    {
        return Err("delivery-size-mismatch");
    }
    let mut target = File::options()
        .create_new(true)
        .write(true)
        .open(target)
        .map_err(|_| "snapshot-unavailable")?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 256 * 1024];
    let mut size = 0u64;
    loop {
        control.check()?;
        let n = source
            .read(&mut buffer)
            .map_err(|_| "snapshot-read-failed")?;
        if n == 0 {
            break;
        }
        size = size.checked_add(n as u64).ok_or("delivery-size-mismatch")?;
        if size > binding.provenance.size {
            return Err("delivery-size-mismatch");
        }
        target
            .write_all(&buffer[..n])
            .map_err(|_| "snapshot-write-failed")?;
        hash.update(&buffer[..n]);
    }
    target.flush().map_err(|_| "snapshot-write-failed")?;
    if size != binding.provenance.size {
        return Err("delivery-size-mismatch");
    }
    if format!("{:x}", hash.finalize()) != binding.provenance.sha256 {
        return Err("delivery-digest-mismatch");
    }
    control.check()
}

pub(crate) async fn issue_keys(
    account: &mut SelectedAccount,
    binding: &Binding,
    market: &str,
) -> Result<KeyCollection> {
    account.validate()?;
    let registered = account
        .tokens
        .get_device_license()
        .map_err(|_| "registered-device-required")?;
    if account.device_license.is_none() {
        account.device_license = Some(registered.splicense.clone());
    }
    let online = crate::license::fetch_online(
        &account.client,
        &account.tokens,
        account.snapshot.user().ok_or("credentials-unavailable")?,
        &account.snapshot,
        binding.provenance.content_id.clone(),
        market.into(),
    )
    .await
    .map_err(|_| "content-license-refused")?;
    account.validate()?;
    let parsed = xodus::licensing::splicense::SPLicense::parse_base64_with_full_content_keys(
        &online.key.splicense_block,
    )
    .map_err(|_| "content-license-malformed")?;
    if !parsed
        .package_name
        .trim_end_matches('\0')
        .eq_ignore_ascii_case(&format!("{}_{}", binding.name, binding.publisher_id))
    {
        return Err("content-license-family-mismatch");
    }
    let device = xodus::licensing::splicense::SPLicense::parse_base64_with_full_content_keys(
        &registered.splicense,
    )
    .map_err(|_| "device-license-malformed")?;
    let key = device
        .encrypted_device_key
        .ok_or("registered-device-key-missing")?
        .derive_device_key();
    let mut keys = KeyCollection::default();
    for (id, packed) in &parsed.full_content_keys {
        if id.len() != 32 {
            return Err("content-key-id-incomplete");
        }
        let first = uuid::Uuid::from_bytes_le(
            id[..16]
                .try_into()
                .map_err(|_| "content-key-id-incomplete")?,
        );
        let second = uuid::Uuid::from_bytes_le(
            id[16..]
                .try_into()
                .map_err(|_| "content-key-id-incomplete")?,
        );
        keys.add(
            KeyId::Guid((first, second)),
            packed
                .unpack(&key)
                .map_err(|_| "content-key-authentication-failed")?
                .to_vec(),
        );
    }
    if keys.keys.is_empty() {
        return Err("content-keys-missing");
    }
    account.validate()?;
    Ok(keys)
}
