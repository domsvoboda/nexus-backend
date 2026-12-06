pub mod api;
pub mod auth;
pub mod clep;
pub mod hardware;
#[cfg(all(target_os = "linux", feature = "linux-keyring"))]
mod keyring_persistence;
#[cfg(all(target_os = "linux", feature = "linux-keyring"))]
pub mod keyring_session;
#[cfg(all(target_os = "linux", feature = "linux-keyring"))]
pub mod keyring_unlock;
pub mod licensing;
pub mod models;
pub mod secrets;
pub mod tokens;

pub const XBOX_LIVE_PACKAGES_PC: &str = "https://packagespc.xboxlive.com";

pub use xal;

pub mod proto {
    pub mod xodus {
        include!(concat!(env!("OUT_DIR"), "/xodus.rs"));
    }
}

pub mod store_license;
pub mod package_identity;
