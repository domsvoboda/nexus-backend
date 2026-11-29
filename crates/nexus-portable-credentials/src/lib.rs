//! Portable, automatically unlocked storage for opaque credential records.
//!
//! `xodus-portable-provider` adapts this store for the CLI and service. The key
//! lives alongside the ciphertext: possession of the entire profile permits
//! decryption. This is not a locked wallet and supplies no Store authorization.

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod engine;
pub mod error;
pub mod format;
pub mod fsx;
pub mod lock;
pub mod store;

pub use error::{Error, ErrorKind, Result};
pub use lock::MutationGuard;
pub use store::{DurableHealth, PortableCredentialStore, StoreOptions, SCHEMA_VERSION};
