//! Opt-in verification of the signed OPC descriptor used by retail MSIXVC2.
//!
//! This is an offline gate, not a Store entitlement or download API. Callers
//! obtain both DER revocation lists from Microsoft PKI and still bind the signed
//! content ID to their selected Store package and the active content license.
//! No timestamp fallback, host trust store, or package-supplied CA is used.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek};

use foreign_types::ForeignType;
use openssl::{
    hash::MessageDigest,
    rsa::Padding,
    sign::Verifier,
    stack::Stack,
    x509::{X509, X509Crl, X509StoreContext, store::X509StoreBuilder, verify::X509VerifyFlags},
};
use sha2::{Digest, Sha256};

use super::opc_xml::{Signature, parse_xml};
use super::{MAX_TOTAL_DECOMPRESSED, open_zip, read_container, read_entry};

const SIGNATURE_DIR: &str = "package/services/digital-signature/xml-signature/";
const CONTENT_TYPES: &str = "[Content_Types].xml";
const MAX_SIGNATURE: u64 = 64 * 1024;
const MAX_CRL: usize = 2 * 1024 * 1024;

pub const ROOT_CRL_URL: &str =
    "https://www.microsoft.com/pkiops/crl/Microsoft%20RSA%20Devices%20Root%20CA%202021.crl";
pub const INTERMEDIATE_CRL_URL: &str =
    "https://www.microsoft.com/pkiops/crl/Microsoft%20RSA%20Third%20Party%20PCA%202023.crl";

// Microsoft PKI repository certificate URL: https://www.microsoft.com/pkiops/certs/
// Root SHA-256: 8c2bb9144d4970c94fb8105cc5d860a58e2e675eb360fdd8c14b30833aaaec1d.
// PCA SHA-256:  e31746b144adf967848a773292ec0b4e67fbbd87f67145e354ff8e6bf02039b3.
const ROOT: &[u8] = include_bytes!("trust/microsoft-rsa-devices-root-ca-2021.der");
const INTERMEDIATE: &[u8] = include_bytes!("trust/microsoft-rsa-third-party-pca-2023.der");
// Xbox Store Content, Microsoft Third Party PCA 2023, Digital Signature, Code
// Signing and Xbox Store Content EKU 1.3.6.1.4.1.311.76.60.2. Fail closed on
// rotation; do not extend package authority to other leaves of this CA.
const STORE_LEAF_SHA256: [u8; 32] = [
    0x58, 0x95, 0x0b, 0xac, 0x2b, 0xf8, 0x50, 0x2b, 0xce, 0x86, 0x3c, 0xaa, 0xf9, 0x74, 0xd7, 0x4c,
    0x2e, 0xed, 0xba, 0xaf, 0x1c, 0x75, 0xc5, 0xbc, 0x8f, 0x42, 0xcd, 0xc8, 0xcb, 0x46, 0x82, 0xb6,
];

/// The two DER CRLs for the pinned chain, from the official Microsoft PKI
/// distribution points. Both signatures and validity windows are checked by
/// OpenSSL; absence or failure is not an offline fallback.
pub struct RevocationLists<'a> {
    pub root: &'a [u8],
    pub intermediate: &'a [u8],
}

/// Exact decompressed parts whose digests were covered by the verified signer.
/// Neither the unsigned OPC content-types index nor the signature XML is exposed.
pub struct VerifiedOpc {
    parts: BTreeMap<String, Vec<u8>>,
}

impl VerifiedOpc {
    pub fn part(&self, name: &str) -> Option<&[u8]> {
        self.parts.get(name).map(Vec::as_slice)
    }

    pub fn part_names(&self) -> impl Iterator<Item = &str> {
        self.parts.keys().map(String::as_str)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OpcError {
    #[error("invalid or unsupported signed MSIXVC2 container")]
    Container,
    #[error("invalid or unsupported MSIXVC2 signature profile")]
    SignatureProfile,
    #[error("MSIXVC2 signature signer is not authorized")]
    Signer,
    #[error("missing or malformed MSIXVC2 revocation material")]
    RevocationMaterial,
    #[error("MSIXVC2 signer certificate chain or revocation status is invalid")]
    Chain,
    #[error("MSIXVC2 signature could not be verified")]
    Signature,
    #[error("MSIXVC2 signature does not cover the expected package parts")]
    Coverage,
    #[error("a signed MSIXVC2 part differs from its manifest digest")]
    PartDigest,
}

/// Verify the restricted Xbox Store OPC profile using one bounded ZIP snapshot.
/// The result carries authenticated part bytes, not a valid installation plan.
pub fn verify<R: Read + Seek>(
    source: R,
    revocation: RevocationLists<'_>,
) -> Result<VerifiedOpc, OpcError> {
    let input = read_container(source).map_err(|_| OpcError::Container)?;
    let mut archive = open_zip(&input).map_err(|_| OpcError::Container)?;
    let signature_name = unique_signature(&archive)?;
    if archive
        .by_name(&signature_name)
        .map_err(|_| OpcError::Container)?
        .size()
        > MAX_SIGNATURE
    {
        return Err(OpcError::SignatureProfile);
    }
    let mut budget = MAX_TOTAL_DECOMPRESSED;
    let xml =
        read_entry(&mut archive, &signature_name, &mut budget).map_err(|_| OpcError::Container)?;
    let signature = parse_xml(&xml).map_err(|_| OpcError::SignatureProfile)?;
    verify_signature(&signature, revocation)?;

    if !signature.parts.contains_key("XboxPackage.cbor")
        || archive.index_for_name(CONTENT_TYPES).is_none()
        || signature.parts.len().checked_add(2) != Some(archive.len())
        || archive.file_names().any(|name| {
            name != signature_name && name != CONTENT_TYPES && !signature.parts.contains_key(name)
        })
    {
        return Err(OpcError::Coverage);
    }

    let mut parts = BTreeMap::new();
    for (name, expected) in signature.parts {
        // Both ZIP-only administrative parts are deliberately excluded.
        if name == signature_name || name == CONTENT_TYPES {
            return Err(OpcError::Coverage);
        }
        let bytes =
            read_entry(&mut archive, &name, &mut budget).map_err(|_| OpcError::Container)?;
        if !matches_sha256(&bytes, &expected) {
            return Err(OpcError::PartDigest);
        }
        parts.insert(name, bytes);
    }
    Ok(VerifiedOpc { parts })
}

fn unique_signature(archive: &zip::ZipArchive<Cursor<&[u8]>>) -> Result<String, OpcError> {
    let mut signatures = archive.file_names().filter_map(|name| {
        let id = name.strip_prefix(SIGNATURE_DIR)?.strip_suffix(".psdsxs")?;
        (!id.is_empty()
            && id.len() <= 80
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
        .then_some(name)
    });
    let name = signatures.next().ok_or(OpcError::SignatureProfile)?;
    if signatures.next().is_some() {
        return Err(OpcError::SignatureProfile);
    }
    Ok(name.to_owned())
}

fn verify_signature(
    signature: &Signature,
    revocation: RevocationLists<'_>,
) -> Result<(), OpcError> {
    if !matches_sha256(&signature.certificate, &STORE_LEAF_SHA256) {
        return Err(OpcError::Signer);
    }
    let leaf = X509::from_der(&signature.certificate).map_err(|_| OpcError::Signer)?;
    verify_chain(&leaf, revocation)?;
    if !matches_sha256(&signature.object, &signature.object_digest) {
        return Err(OpcError::Signature);
    }
    let key = leaf.public_key().map_err(|_| OpcError::Signer)?;
    if key.id() != openssl::pkey::Id::RSA || signature.signature.len() != key.size() {
        return Err(OpcError::Signature);
    }
    let mut verifier =
        Verifier::new(MessageDigest::sha256(), &key).map_err(|_| OpcError::Signature)?;
    verifier
        .set_rsa_padding(Padding::PKCS1)
        .map_err(|_| OpcError::Signature)?;
    if verifier
        .verify_oneshot(&signature.signature, &signature.signed_info)
        .map_err(|_| OpcError::Signature)?
    {
        Ok(())
    } else {
        Err(OpcError::Signature)
    }
}

fn matches_sha256(bytes: &[u8], expected: &[u8; 32]) -> bool {
    let actual: [u8; 32] = Sha256::digest(bytes).into();
    actual == *expected
}

// openssl 0.10 exposes the file-based CRL lookup but not the in-memory add
// operation. The C API adds its own reference to the CRL on success.
unsafe extern "C" {
    fn X509_STORE_add_crl(
        store: *mut openssl_sys::X509_STORE,
        crl: *mut openssl_sys::X509_CRL,
    ) -> std::ffi::c_int;
}

fn add_crl(store: &mut X509StoreBuilder, der: &[u8], issuer: &X509) -> Result<(), OpcError> {
    if der.is_empty() || der.len() > MAX_CRL {
        return Err(OpcError::RevocationMaterial);
    }
    let list = X509Crl::from_der(der).map_err(|_| OpcError::RevocationMaterial)?;
    if list.to_der().map_err(|_| OpcError::RevocationMaterial)? != der
        || list
            .issuer_name()
            .try_cmp(issuer.subject_name())
            .map_err(|_| OpcError::RevocationMaterial)?
            .is_ne()
    {
        return Err(OpcError::RevocationMaterial);
    }
    // Both pointers borrow live OpenSSL objects, and the mutably borrowed store
    // is not visible to any other operation until construction is complete.
    if unsafe { X509_STORE_add_crl(store.as_ptr(), list.as_ptr()) } != 1 {
        let _ = openssl::error::ErrorStack::get();
        return Err(OpcError::RevocationMaterial);
    }
    Ok(())
}

fn verify_chain(leaf: &X509, lists: RevocationLists<'_>) -> Result<(), OpcError> {
    let root = X509::from_der(ROOT).map_err(|_| OpcError::Chain)?;
    let intermediate = X509::from_der(INTERMEDIATE).map_err(|_| OpcError::Chain)?;
    let mut store = X509StoreBuilder::new().map_err(|_| OpcError::Chain)?;
    add_crl(&mut store, lists.root, &root)?;
    add_crl(&mut store, lists.intermediate, &intermediate)?;
    store.add_cert(root).map_err(|_| OpcError::Chain)?;
    store
        .set_flags(
            X509VerifyFlags::X509_STRICT
                | X509VerifyFlags::CRL_CHECK
                | X509VerifyFlags::CRL_CHECK_ALL,
        )
        .map_err(|_| OpcError::Chain)?;
    let mut chain = Stack::new().map_err(|_| OpcError::Chain)?;
    chain.push(intermediate).map_err(|_| OpcError::Chain)?;
    let mut context = X509StoreContext::new().map_err(|_| OpcError::Chain)?;
    if context
        .init(&store.build(), leaf, &chain, |context| {
            context.verify_cert()
        })
        .map_err(|_| OpcError::Chain)?
    {
        Ok(())
    } else {
        Err(OpcError::Chain)
    }
}

#[cfg(test)]
mod tests;
