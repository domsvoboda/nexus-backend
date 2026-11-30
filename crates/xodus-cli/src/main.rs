use std::process::ExitCode;

use clap::{Args, CommandFactory, Parser, Subcommand};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use xodus::tokens::TokenManager;

mod commands;
#[cfg(target_os = "linux")]
mod dlc_view_launch;
#[cfg(target_os = "linux")]
mod uwp_package;
#[cfg(target_os = "linux")]
mod store_bundle;
#[cfg(target_os = "linux")]
mod encrypted_container;
#[cfg(target_os = "linux")]
mod encrypted_install;
#[cfg(target_os = "linux")]
mod bundle_operation;
#[cfg(target_os = "linux")]
mod store_delivery;
mod package_limits;
mod license;
mod license_cache;
mod installation_state;
#[cfg(all(target_os = "linux", feature = "msixvc2-stage"))]
mod msixvc2_install;
mod msixvc2_metadata;
mod package;
mod package_plan;
mod provider;
#[cfg(feature = "native-webview")]
mod webview;
#[cfg(not(feature = "native-webview"))]
#[path = "webview_stdio.rs"]
mod webview;

#[cfg(all(target_os = "linux", feature = "msixvc2-stage"))]
const STREAMING_HELP: &str = "Nexus capabilities: update-recovery-v1\nNexus capabilities: msixvc2-fresh-v1";
#[cfg(not(all(target_os = "linux", feature = "msixvc2-stage")))]
const STREAMING_HELP: &str = "Nexus capabilities: update-recovery-v1";

#[cfg(target_os = "linux")]
#[derive(Args)]
struct StorePackageArgs {
    #[arg(long)]
    selected_sku: Option<String>,
    #[arg(long)]
    installation_id: Option<String>,
    /// Reuse an original local encrypted bundle with fresh Store authorization.
    #[arg(long)]
    archive: Option<String>,
    #[arg(long)]
    progress_json: bool,
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=2))]
    progress_version: u8,
    #[arg(long, requires = "progress_json")]
    control_stdin: bool,
    product: String,
    destination: String,
    #[arg(long)]
    version: Option<String>,
    #[arg(long)]
    package_tool: Option<String>,
    #[arg(long)]
    selected_content_id: Option<String>,
    #[arg(long, default_value = "US")]
    market: String,
}

#[cfg(target_os = "linux")]
#[derive(Args)]
struct InspectPackageArgs {
    source: String,
    #[arg(long, required = true)]
    json: bool,
}

#[cfg(target_os = "linux")]
#[derive(Args)]
struct PreparePackageLaunchArgs {
    source: String,
    #[arg(long, required = true)]
    json: bool,
}

#[cfg(target_os = "linux")]
#[derive(Args)]
struct RunPackageArgs {
    source: String,
    wine: String,
    #[arg(long)]
    installation_id: String,
}

#[cfg(target_os = "linux")]
#[derive(Args)]
struct PackageInstallSupportArgs {
    #[arg(long, required = true)]
    json: bool,
}

#[cfg(target_os = "linux")]
#[derive(Args)]
struct InstallPackageArgs {
    path: String,
    destination: String,
    #[arg(long)]
    allow_unsigned: bool,
    #[arg(long, conflicts_with = "allow_unsigned")]
    package_tool: Option<String>,
    #[arg(long)]
    framework: Vec<String>,
    #[arg(long)]
    embedded_resources_only: bool,
}

#[derive(Subcommand)]
enum SubCommand {
    #[cfg(target_os = "linux")]
    #[command(about = "Acquire and verify a Store APPXBUNDLE using the selected license account", after_help = "Nexus capabilities: store-bundle-install-v1\nNexus capabilities: store-bundle-progress-v1\nNexus capabilities: store-bundle-progress-v2\nNexus capabilities: store-bundle-controls-v1")]
    InstallStoreBundle(StorePackageArgs),
    #[cfg(target_os = "linux")]
    #[command(about = "Acquire and verify a supported Store package using the selected license account", after_help = "Nexus capabilities: store-package-install-v1\nNexus capabilities: store-appx-install-v1\nNexus capabilities: store-eappxbundle-install-v1\nNexus capabilities: store-eappx-install-v1\nNexus capabilities: store-bundle-progress-v1\nNexus capabilities: store-bundle-progress-v2\nNexus capabilities: store-bundle-controls-v1")]
    InstallStorePackage(StorePackageArgs),
    #[cfg(target_os = "linux")]
    #[command(about = "Safely replace an installed Store package, retaining the previous tree", after_help = "Nexus capabilities: store-package-update-v1\nNexus capabilities: store-bundle-progress-v1\nNexus capabilities: store-bundle-progress-v2\nNexus capabilities: store-bundle-controls-v1")]
    UpdateStorePackage(StorePackageArgs),
    #[cfg(target_os = "linux")]
    #[command(about = "Check the current Store package version for a verified installation", after_help = "Nexus capabilities: store-package-update-v1")]
    CheckPackageUpdate {
        source: String,
        #[arg(long, required = true)]
        json: bool,
        #[arg(long, default_value = "US")]
        market: String,
    },
    #[cfg(target_os = "linux")]
    #[command(about = "Validate a Store bundle installation without launching or accessing accounts", after_help = "Nexus capabilities: store-bundle-install-v1")]
    InspectBundle(InspectPackageArgs),
    #[cfg(target_os = "linux")]
    #[command(about = "Validate an installed package without launching or accessing accounts", after_help = "Nexus capabilities: package-install-v1\nNexus capabilities: eappxbundle-launch-v1\nNexus capabilities: eappx-launch-v1")]
    InspectPackage(InspectPackageArgs),
    #[cfg(target_os = "linux")]
    #[command(about = "Prepare a verified Store bundle session without accessing accounts", after_help = "Nexus capabilities: store-bundle-launch-v1")]
    PrepareBundleLaunch(PreparePackageLaunchArgs),
    #[cfg(target_os = "linux")]
    #[command(about = "Prepare a verified package launch without accessing accounts", after_help = "Nexus capabilities: package-launch-v1\nNexus capabilities: eappxbundle-launch-v1\nNexus capabilities: eappx-launch-v1")]
    PreparePackageLaunch(PreparePackageLaunchArgs),
    #[cfg(target_os = "linux")]
    #[command(about = "Launch a verified Store bundle bound to its prepared identity", after_help = "Nexus capabilities: store-bundle-launch-v1")]
    RunStoreBundle(RunPackageArgs),
    #[cfg(target_os = "linux")]
    #[command(about = "Launch a verified package bound to its prepared identity", after_help = "Nexus capabilities: package-launch-v1\nNexus capabilities: eappxbundle-launch-v1\nNexus capabilities: eappx-launch-v1")]
    RunPackage(RunPackageArgs),

    #[cfg(target_os = "linux")]
    #[command(about = "Check bundle verifier prerequisites without accessing accounts")]
    BundleInstallSupport(PackageInstallSupportArgs),
    #[cfg(target_os = "linux")]
    #[command(about = "Report implemented package formats and verifier availability", after_help = "Nexus capabilities: package-install-v1")]
    PackageInstallSupport(PackageInstallSupportArgs),
    #[cfg(target_os = "linux")]
    #[command(about = "Install a local APPXBUNDLE") ]
    InstallBundle(InstallPackageArgs),
    #[cfg(target_os = "linux")]
    #[command(about = "Install a local supported package", after_help = "Nexus capabilities: package-install-v1")]
    InstallPackage(InstallPackageArgs),
    #[cfg(all(target_os = "linux", feature = "linux-keyring"))]
    #[command(about = "Gracefully stop only a Nexus-owned session keyring without accessing credentials")]
    KeyringSessionStop {
        #[arg(long)]
        provider_pid: u32,
    },
    #[cfg(all(target_os = "linux", feature = "linux-keyring"))]
    #[command(about = "Create the first default wallet using the provider's password dialog")]
    KeyringCreate {
        #[arg(long, default_value = "")]
        window_id: String,
    },
    #[cfg(all(target_os = "linux", feature = "linux-keyring"))]
    #[command(about = "Unlock the default system wallet without reading credentials or signing in")]
    KeyringUnlock {
        #[arg(long, default_value = "")]
        window_id: String,
    },
    #[command(about = "Resolve public Store packages without sign-in or downloading", after_help = "Nexus capabilities: store-package-selection-v1")]
    ResolvePackage {
        product: String,
        #[arg(long)]
        json: bool,
        #[arg(long, default_value = "US")]
        market: String,
        #[arg(long, help = "Include parent-bound PC Durable packages for managed DLC installation")]
        include_dlc: bool,
        #[arg(long, help = "Include x64 Store APPXBUNDLE installation choices")]
        include_bundles: bool,
        #[arg(long, help = "Include eligible Store APPX, APPXBUNDLE and EAPPXBUNDLE game installation choices")]
        include_packages: bool,
    },
    #[command(about = "Inspect a local MSIXVC2 descriptor without signing in or extracting files")]
    InspectMsixvc2 { path: std::path::PathBuf },
    #[cfg(all(target_os = "linux", feature = "msixvc2-stage"))]
    #[command(name = "stage-msixvc2", about = "Verify and install MSIXVC2 into a new isolated directory without enabling launch")]
    StageMsixvc2(msixvc2_install::Options),
    #[command(about = "Download msixvc or xsp files fo given game")]
    Download {
        product: String,
        #[arg(short, long)]
        market: Option<String>,
        #[arg(
            long,
            default_value_t = false,
            help = "Display download URLs instead of downloading"
        )]
        dry_run: bool,
    },
    #[command(about = "Dump CIKs for use with XvdTool")]
    License {
        #[clap(help = "Content Id of a license")]
        content_id: String,
        #[clap(help = "A path where to dump CIKs")]
        ciks: String,
        #[arg(short, long)]
        market: Option<String>,
    },
    #[command(about = "Extract locally stored msixvc file")]
    Extract {
        path: String,
        destination: String,
        #[arg(short, long)]
        market: Option<String>,
    },
    #[command(
        about = "Extract a locally stored EAppx/EMSIX package (research task, see issue #91)"
    )]
    ExtractEappx {
        path: String,
        destination: String,
        #[arg(short, long, help = "Path to a keyfile with content decryption keys")]
        key_file: Option<String>,
    },
    #[command(about = "List, switch to or forget saved Store/Game Pass accounts")]
    SavedAccounts {
        /// Explicitly retain Store accounts for later switching.
        #[arg(long, conflicts_with_all = ["use_account", "forget"])]
        enable: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Make this saved account the active Store/Game Pass account.
        #[arg(long = "use", conflicts_with = "forget")]
        use_account: Option<String>,
        /// Forget this saved account.
        #[arg(long)]
        forget: Option<String>,
    },
    #[command(about = "Show whether Nexus has a stored Microsoft account")]
    Account {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    #[command(about = "Read Xbox gamertag and gamerpic for the stored account")]
    Profile {
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Read the profile of the Store/Game Pass (license) account.
        #[arg(long, default_value_t = false)]
        license: bool,
    },
    #[command(about = "Extended native Nexus social services") ]
    NativeSocial {
        #[command(subcommand)]
        action: commands::native_social::Action,
    },
    #[command(about = "Explicit Xbox friends and text chat, JSON request on standard input")]
    Social {
        #[arg(long, required = true)]
        json: bool,
    },
    #[command(about = "Read Xbox time played and last activity for one title without starting sign-in")]
    GameActivity {
        title_id: u32,
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Read achievements for one Xbox title without signing in or unlocking anything")]
    Achievements {
        title_id: u32,
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Read account product entitlements without starting sign-in")]
    Library {
        #[arg(long, default_value_t = false)]
        json: bool,
        #[arg(long, default_value = "US")]
        market: String,
    },
    Login {
        #[arg(long, default_value_t = false, help = "Sign in the Xbox player account instead of the license account")]
        player: bool,
        #[arg(long, default_value_t = false, help = "Renew the existing role with the same Microsoft identity, preserving it on cancellation")]
        reauth: bool,
    },
    Logout {
        #[arg(long, default_value_t = false, help = "Remove device license")]
        device: bool,
        #[arg(long, default_value_t = false, help = "Sign out only the Xbox player account")]
        player: bool,
    },
    #[command(about = "Download and extract the game through streaming algorithm")]
    #[command(after_help = STREAMING_HELP)]
    Streaming {
        source: String,
        destination: String,
        #[arg(long, help = "Content ID explicitly selected from resolve-package for this Store product")]
        selected_content_id: Option<String>,
        #[cfg(all(target_os = "linux", feature = "msixvc2-stage"))]
        #[arg(long, requires_all = ["selected_content_id", "progress_json"], help = "Allow MSIXVC2 only for a newly reserved private Store base installation")]
        fresh_msixvc2: bool,
        #[arg(
            long,
            help = "Emit Nexus progress protocol v1 as newline-delimited JSON"
        )]
        progress_json: bool,
        #[arg(
            long,
            requires = "progress_json",
            help = "Accept pause/resume JSON commands on stdin"
        )]
        control_stdin: bool,
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=1_048_576), help = "Aggregate download bandwidth in KiB/s, 0 for unlimited; accepts live set-download-limit stdin control")]
        download_limit_kib: u32,
        #[arg(
            long,
            default_value_t = false,
            help = "Attempt to skip downloading NTFS metadata to be faste while missing some files"
        )]
        try_skip_ntfs: bool,
        #[arg(short, long)]
        parallel: Option<usize>,
        #[arg(short, long)]
        market: Option<String>,
    },
    #[cfg(unix)]
    #[command(about = "Run a game with Wine")]
    Run {
        source: String,
        wine: String,
        #[arg(short, long)]
        exe: Option<String>,
        #[arg(long, default_value_t = false)]
        materialize_exe: bool,
        #[arg(long, default_value_t = false)]
        materialize_chain: bool,
        #[arg(short, long)]
        market: Option<String>,
        #[arg(long = "license-cache", help = "Directory for device-bound offline licenses (--license-cache) used when Microsoft is unreachable")]
        license_cache: Option<String>,
        #[arg(
            long,
            default_value_t = false,
            requires = "license_cache",
            help = "Launch on the stored offline license without contacting Microsoft (the launcher sets this once it finds Microsoft unreachable)"
        )]
        offline: bool,
    },
    #[command(about = "Generate or decrypt base64-encoded CLEP challenge data")]
    Clep {
        #[command(subcommand)]
        action: ClepAction,
    },
    #[command(about = "Decode SPLicenseBlock")]
    SpLicense {
        block: String,
    },
    #[command(about = "Show or change whether this device is the account's designated offline PC (JSON on stdout)")]
    OfflinePc {
        #[arg(long, help = "Designate (true) or undesignate (false) this device; requires --confirm")]
        set: Option<bool>,
        #[arg(long, default_value_t = false, help = "Acknowledge that Microsoft limits changes and allows one offline PC per account")]
        confirm: bool,
        #[arg(long = "license-cache", help = "Offline license directory (run --license-cache) to clear when this device is not, or is no longer, designated")]
        license_cache: Option<String>,
    },
}

#[derive(Subcommand)]
enum ClepAction {
    #[command(
        about = "Generate a base64-encoded CLEP challenge (V2 and V4) from SMBIOS/disk serial data"
    )]
    Generate {
        #[arg(
            long,
            help = "Base64-encoded SMBIOS data (up to 256 bytes, zero-padded)"
        )]
        smbios: Option<String>,
        #[arg(
            long,
            help = "Base64-encoded disk serial (up to 64 bytes, zero-padded)"
        )]
        disk_serial: Option<String>,
    },
    #[command(about = "Decrypt a base64-encoded CLEP challenge back into its plaintext fields")]
    Decrypt {
        #[clap(help = "Base64-encoded, obfuscated CLEP challenge data (2048 bytes)")]
        data: String,
    },
}

#[derive(Parser)]
#[command(version, about = "Nexus Backend command-line client", long_about = None)]
struct CliArgs {
    #[cfg(not(feature = "native-webview"))]
    #[arg(long, help = "Use Nexus external sign-in UI protocol version 1 on private stdio")]
    external_webview_stdio: bool,
    // Explicit, versioned credential-provider selection. Parsed BEFORE any global
    // keyring initialisation. Omitting these keeps the original system-keychain
    // behaviour; there is no environment variable and no fallback.
    #[arg(
        long,
        value_name = "PROVIDER",
        help = "Credential provider to use explicitly (accepted: legacy|portable; default keeps the system keyring)"
    )]
    credential_store: Option<String>,
    #[arg(
        long,
        value_name = "PROFILE",
        help = "Private credential profile name; required with --credential-store portable"
    )]
    profile: Option<String>,
    #[arg(long, help = "Print non-secret portable credential provider status as JSON, then exit")]
    provider_status: bool,
    #[command(subcommand)]
    /// Omitted only for standalone `--provider-status`; otherwise required.
    command: Option<SubCommand>,
}

/// Private base directory for portable credential profiles.
///
/// Honours XDG_STATE_HOME when set, else ~/.local/state. No production path is
/// invented here: the store creates the per-profile directory 0700 on first write.
fn portable_profile_base() -> std::path::PathBuf {
    if let Some(state) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return std::path::PathBuf::from(state).join("xodus");
    }
    match std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        Some(home) => std::path::PathBuf::from(home).join(".local/state/xodus"),
        None => std::env::temp_dir().join("xodus-state"),
    }
}

#[cfg(target_os = "linux")]
async fn dispatch_bundle_command(
    command: &SubCommand,
    installer: &mut impl store_bundle::Installer,
) -> Option<ExitCode> {
    if let SubCommand::InstallStoreBundle(args) | SubCommand::InstallStorePackage(args) | SubCommand::UpdateStorePackage(args) = command {
        let updating = matches!(command, SubCommand::UpdateStorePackage(_));
        if updating != args.installation_id.is_some() || updating && args.archive.is_some() {
            eprintln!("Store update: an update requires --installation-id and fresh Store acquisition");
            return Some(ExitCode::FAILURE);
        }
        let StorePackageArgs {
            installation_id,
            selected_sku,
            archive,
            product,
            destination,
            version,
            package_tool,
            selected_content_id,
            market,
            progress_json,
            progress_version,
            control_stdin,
        } = args;
        return Some(
            installer
                .install(
                    product,
                    destination,
                    version.as_deref(),
                    package_tool.as_deref(),
                    store_bundle::StoreScope {
                        update: installation_id.as_deref(),
                        archive: archive.as_deref(),
                        selected_sku: selected_sku.as_deref(),
                        accept_appx: !matches!(command, SubCommand::InstallStoreBundle(_)),
                        progress_version: *progress_version,
                        control_stdin: *control_stdin,
                        progress_json: *progress_json,
                        market,
                        content_id: selected_content_id.as_deref(),
                    },
                )
                .await,
        );
    }
    if let SubCommand::BundleInstallSupport(PackageInstallSupportArgs { .. }) = command {
        println!(
            "{}",
            serde_json::json!({"schema":1,"available":uwp_package::verifier_available()})
        );
        return Some(ExitCode::SUCCESS);
    }
    if let SubCommand::PrepareBundleLaunch(PreparePackageLaunchArgs { source, .. }) = command {
        return Some(match uwp_package::prepare_launch(source) {
            Ok(value) => {
                println!("{value}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Bundle launch preparation: {error}");
                ExitCode::FAILURE
            }
        });
    }
    if let SubCommand::RunStoreBundle(RunPackageArgs {
        source,
        wine,
        installation_id,
    }) = command
    {
        return Some(uwp_package::launch_store(source, wine, installation_id));
    }
    if let SubCommand::InspectBundle(InspectPackageArgs { source, .. }) = command {
        return Some(match uwp_package::inspect(source) {
            Ok(value) => {
                println!("{value}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Bundle validation: {error}");
                ExitCode::FAILURE
            }
        });
    }
    if let SubCommand::PackageInstallSupport(..) = command {
        println!(
            "{}",
            serde_json::json!({"schema":1,"available":uwp_package::verifier_available(),"packageFormats":["APPXBUNDLE","APPX"],"storePackageFormats":["APPXBUNDLE","APPX","EAPPXBUNDLE","EAPPX"],"authorizedLocalPackageFormats":["EAPPXBUNDLE","EAPPX"]})
        );
        return Some(ExitCode::SUCCESS);
    }
    if let SubCommand::InspectPackage(InspectPackageArgs { source, .. }) = command {
        return Some(match uwp_package::inspect_package(source) {
            Ok(value) => {
                println!("{value}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Package validation: {error}");
                ExitCode::FAILURE
            }
        });
    }
    if let SubCommand::PreparePackageLaunch(PreparePackageLaunchArgs { source, .. }) = command {
        return Some(match uwp_package::prepare_package_launch(source) {
            Ok(value) => {
                println!("{value}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Package launch preparation: {error}");
                ExitCode::FAILURE
            }
        });
    }
    if let SubCommand::RunPackage(RunPackageArgs {
        source,
        wine,
        installation_id,
    }) = command
    {
        return Some(uwp_package::launch_package(source, wine, installation_id));
    }
    if let SubCommand::Run {
        source,
        wine,
        exe,
        materialize_exe,
        materialize_chain,
        market,
        license_cache,
        offline,
    } = command
    {
        if uwp_package::is_bundle(source) {
            if exe.is_some()
                || *materialize_exe
                || *materialize_chain
                || market.is_some()
                || license_cache.is_some()
                || *offline
            {
                eprintln!("Bundle launch does not accept MSIXVC options");
                return Some(ExitCode::FAILURE);
            }
            return Some(uwp_package::launch(source, wine));
        }
    }
    None
}

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    if let Some(code) = dlc_view_launch::dispatch() {
        return code;
    }
    run_main()
}

#[tokio::main]
async fn run_main() -> ExitCode {
    let filter = tracing_subscriber::EnvFilter::from_env("XODUS_LOG");
    let registry =
        tracing_subscriber::registry().with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr).with_filter(filter));

    #[cfg(feature = "tokio_console")]
    {
        use tracing::level_filters::LevelFilter;
        use tracing_subscriber::filter::Targets;

        let console_filter = Targets::new()
            .with_target("tokio", LevelFilter::TRACE)
            .with_target("runtime", LevelFilter::TRACE);
        let console_layer = console_subscriber::spawn().with_filter(console_filter);
        registry.with(console_layer).init();
    }
    #[cfg(not(feature = "tokio_console"))]
    {
        registry.init();
    }
    let mut args = CliArgs::parse();
    if args.provider_status && args.command.is_some() {
        eprintln!("NEXUS_CREDENTIAL_ERROR_V1 credential-status-conflict");
        eprintln!("--provider-status is a standalone query; do not supply a subcommand");
        return ExitCode::FAILURE;
    }
    // A subcommand is required unless this is the standalone provider-status query.
    if args.command.is_none() && !args.provider_status {
        CliArgs::command().print_help().ok();
        eprintln!("\nerror: a subcommand is required unless --provider-status is given");
        return ExitCode::FAILURE;
    }
    // Early keyring subcommands must run BEFORE portable/legacy secret
    // initialisation and before the later owned `command` binding, so they borrow
    // the parsed command here. Without this the linux-keyring (default) build
    // references a name that does not exist yet.
    #[cfg(all(target_os = "linux", feature = "linux-keyring"))]
    let keyring_command = args
        .command
        .as_ref()
        .filter(|c| matches!(c, SubCommand::KeyringSessionStop { .. } | SubCommand::KeyringUnlock { .. } | SubCommand::KeyringCreate { .. }));

    #[cfg(all(target_os = "linux", feature = "linux-keyring"))]
    if let Some(SubCommand::KeyringSessionStop { provider_pid }) = keyring_command {
        let state = xodus::keyring_session::stop_session_provider(*provider_pid);
        println!("{}", serde_json::json!({"schema": 1, "state": state.as_str()}));
        return if state == xodus::keyring_session::StopState::Unavailable { ExitCode::FAILURE } else { ExitCode::SUCCESS };
    }
    #[cfg(all(target_os = "linux", feature = "linux-keyring"))]
    if let Some(SubCommand::KeyringUnlock { window_id } | SubCommand::KeyringCreate { window_id }) = keyring_command {
        use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
        let cancelled = Arc::new(AtomicBool::new(false));
        let signal = cancelled.clone();
        let state = if ctrlc::set_handler(move || { signal.store(true, Ordering::SeqCst); }).is_err() {
            xodus::keyring_unlock::UnlockState::Unavailable
        } else {
            if matches!(keyring_command, Some(SubCommand::KeyringCreate { .. })) {
                xodus::keyring_unlock::create_default(window_id, &cancelled)
            } else {
                xodus::keyring_unlock::unlock_default(window_id, &cancelled)
            }
        };
        println!("{}", serde_json::json!({"schema": 1, "state": state.as_str()}));
        return ExitCode::SUCCESS;
    }
    #[cfg(not(feature = "native-webview"))]
    if args.external_webview_stdio {
        webview::enable_stdio();
    }

    if let Some(SubCommand::InspectMsixvc2 { path }) = &args.command {
        return msixvc2_metadata::inspect_local(path);
    }
    // Reject stage reuse before provider/device setup. The internal launch and
    // streaming guards also cover direct calls to those handlers.
    #[cfg(unix)]
    if let Some(SubCommand::Run { source: target, .. }
        | SubCommand::Extract { destination: target, .. }
        | SubCommand::Streaming { destination: target, .. }) = &args.command
        && let Err(error) = installation_state::require_legacy_layout(std::path::Path::new(target))
    {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    #[cfg(target_os = "linux")]
    if let Some(SubCommand::InstallBundle(install) | SubCommand::InstallPackage(install)) = &args.command {
        let InstallPackageArgs { path, destination, allow_unsigned, package_tool, framework, embedded_resources_only } = install;
        return uwp_package::install(path, destination, *allow_unsigned, package_tool.as_deref(), framework, *embedded_resources_only, matches!(&args.command, Some(SubCommand::InstallPackage(..))));
    }

    // Explicit provider selection happens BEFORE any global keychain init, so a
    // portable selection never touches the system wallet, and a rejected
    // selection never falls back to it.
    // Reject anything outside the advertised mode list before parsing, so the
    // `--help` surface and the accepted values can never drift apart.
    if let Some(mode) = args.credential_store.as_deref() {
        if !provider::SUPPORTED_MODES.split('|').any(|m| m == mode) {
            eprintln!("NEXUS_CREDENTIAL_ERROR_V1 credential-provider-unknown-mode");
            eprintln!("--credential-store must be one of: {}", provider::SUPPORTED_MODES);
            return ExitCode::FAILURE;
        }
    }
    let selection = match provider::select(args.credential_store.as_deref(), args.profile.as_deref()) {
        Ok(selection) => selection,
        Err(error) => {
            eprintln!("NEXUS_CREDENTIAL_ERROR_V1 {}", error.code());
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    // Capture the validated root once without opening or creating the profile.
    let portable = match selection.as_ref().filter(|s| !s.is_legacy()) {
        Some(s) => match provider::CapturedProvider::new(s, portable_profile_base()) {
            Ok(captured) => Some((s, captured)),
            Err(error) => {
                eprintln!("NEXUS_CREDENTIAL_ERROR_V1 {}", error.code());
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    #[cfg(all(target_os = "linux", feature = "msixvc2-stage"))]
    if let Some(SubCommand::Streaming { fresh_msixvc2: true, destination, source, .. }) = &args.command {
        if portable.is_none() {
            eprintln!("MSIXVC2 staging requires an explicitly selected portable Store profile.");
            return ExitCode::FAILURE;
        }
        if destination != "." || source.contains("://") || uuid::Uuid::try_parse(source).is_ok()
            || msixvc2_install::checked_reservation().is_err() {
            eprintln!("MSIXVC2 staging requires an empty private reservation and a Store product.");
            return ExitCode::FAILURE;
        }
    }
    if args.provider_status {
        let Some((s, captured)) = portable else {
            eprintln!("NEXUS_CREDENTIAL_ERROR_V1 credential-provider-missing");
            eprintln!("select --credential-store portable --profile <id> first");
            return ExitCode::FAILURE;
        };
        // Read-only health query, even for a fresh profile. No HTTP client,
        // write-readiness probe, keyring or remote device registration.
        return match xodus_portable_provider::PortableBackend::open(s, captured.profile_root) {
            Ok(backend) => {
                println!("{}", provider::status_json(backend.status_code()));
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("NEXUS_CREDENTIAL_ERROR_V1 {}", error.code());
                ExitCode::FAILURE
            }
        };
    }

    if let (Some((selection, captured)), Some(SubCommand::Account { json })) = (&portable, &args.command) {
        // Local observation is not permission to initialize an account or test writes.
        return print_account(*json, xodus_portable_provider::PortableBackend::observed_users(selection, captured.profile_root.clone()));
    }

    #[cfg(all(target_os = "linux", feature = "msixvc2-stage"))]
    if let Some(SubCommand::StageMsixvc2(options)) = &args.command {
        let Some((selection, captured)) = &portable else {
            eprintln!("Select an already signed-in portable Store account with --credential-store portable --profile <id>.");
            return ExitCode::FAILURE;
        };
        return msixvc2_install::run(options, selection, captured).await;
    }

    #[cfg(target_os = "linux")]
    if let Some(command) = &args.command {
        let open_tokens = || match &portable {
            Some((selection, captured)) => {
                match provider::compose(selection, captured.profile_root.clone()) {
                    Ok(provider::Composition::Portable { tokens, .. }) => Ok(tokens),
                    Err(error) => {
                        eprintln!("NEXUS_CREDENTIAL_ERROR_V1 {}", error.code());
                        Err("credentials-unavailable")
                    }
                    _ => Err("credentials-unavailable"),
                }
            }
            None => {
                xodus::secrets::init_secrets().map_err(|_| "credentials-unavailable")?;
                Ok(TokenManager::with_keychain_and_memory())
            }
        };
        if let SubCommand::CheckPackageUpdate { source, market, .. } = command {
            return match uwp_package::update::check(source, market, open_tokens).await {
                Ok(value) => {
                    println!("{value}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("Store update: {error}");
                    ExitCode::FAILURE
                }
            };
        }
        let mut installer = store_bundle::SystemInstaller(open_tokens);
        if let Some(code) = dispatch_bundle_command(command, &mut installer).await {
            return code;
        }
    }

    // Bound connection setup, not the duration of actual game downloads.
    let client = match reqwest::ClientBuilder::new()
        .user_agent(format!("xodus-cli/{}", env!("CARGO_PKG_VERSION")))
        .connection_verbose(true)
        .connect_timeout(std::time::Duration::from_secs(10))
        .build()
    {
        Ok(client) => client,
        Err(_) => {
            eprintln!("Unable to initialize the HTTPS client. Check system CA certificates and TLS configuration.");
            return ExitCode::FAILURE;
        }
    };
    // Public preflight must not activate a keyring, provision a device or sign in.
    if let Some(SubCommand::ResolvePackage { product, json: _, market, include_dlc, include_bundles, include_packages }) = &args.command {
        return match package_plan::resolve(&client, &product.to_uppercase(), &market.to_uppercase()).await {
            Ok(plan) => {
                let plan = if *include_packages { plan.with_package_selection() } else { plan };
                let plan = if *include_bundles { plan.with_bundle_selection() } else { plan };
                let plan = if *include_dlc { plan } else { plan.without_durable_selection() };
                println!("{}", plan.json(&product.to_uppercase(), &market.to_uppercase())); ExitCode::SUCCESS
            },
            Err(error) => { eprintln!("{error}"); ExitCode::FAILURE },
        };
    }
    let (portable_composition, captured_provider) = match portable {
        Some((s, captured)) => match provider::compose(s, captured.profile_root.clone()) {
            Ok(composition) => (Some(composition), Some(captured)),
            Err(error) => {
                eprintln!("NEXUS_CREDENTIAL_ERROR_V1 {}", error.code());
                eprintln!("{error}");
                return ExitCode::FAILURE;
            }
        },
        None => (None, None),
    };
    // Past this point every path needs a real subcommand; the standalone
    // provider-status query already returned above.
    let Some(command) = args.command.take() else {
        eprintln!("NEXUS_CREDENTIAL_ERROR_V1 credential-command-missing");
        return ExitCode::FAILURE;
    };
    let tokens = match portable_composition {
        Some(provider::Composition::Portable { tokens, .. }) => tokens,
        _ => {
            // Original production path, unchanged.
            if let Err(error) = xodus::secrets::init_secrets() {
                xodus::tokens::store::TokenStoreError::from(error).report();
                return ExitCode::FAILURE;
            }
            TokenManager::with_keychain_and_memory()
        }
    };

    // Clep/SpLicense are pure local data transforms and Logout only removes
    // stored credentials - none of them need a device identity, so don't
    // force provisioning (network + keychain access) just to run them. This
    // matters in practice: on a session with no usable secret-service
    // keychain, provisioning fails outright, which previously meant even
    // these fully offline commands were unusable.
    let needs_device_credentials = !matches!(
        command,
        SubCommand::Account { .. }
            | SubCommand::SavedAccounts { .. }
            | SubCommand::Profile { .. }
            | SubCommand::Social { .. }
            | SubCommand::NativeSocial { .. }
            | SubCommand::GameActivity { .. }
            | SubCommand::Achievements { .. }
            | SubCommand::Library { .. }
            | SubCommand::Clep { .. }
            | SubCommand::SpLicense { .. }
            | SubCommand::Logout { .. }
            | SubCommand::Login { reauth: true, .. }
    );
    // An offline launch never contacts Microsoft: the stored device license
    // and the stored offline content license are all it uses.
    #[cfg(unix)]
    let offline_launch = matches!(command, SubCommand::Run { offline: true, .. });
    #[cfg(not(unix))]
    let offline_launch = false;
    // A launch with an offline license cache may outlive the device token
    // (it expires while the device is offline). Renewal needs Microsoft, so a
    // failed renewal must not end the launch before the content-license step,
    // which still decides: only an unreachable Microsoft lets the stored
    // offline license stand in, a refusal fails as before.
    #[cfg(unix)]
    let launch_with_license_cache = matches!(command, SubCommand::Run { license_cache: Some(_), .. });
    #[cfg(not(unix))]
    let launch_with_license_cache = false;
    if needs_device_credentials && !offline_launch {
        // Portable CLI AND service composition already established the binding,
        // key and real encrypted write readiness before returning TokenManager.
        if let Err(error) = xodus::tokens::device::ensure_device_credentials(&client, &tokens).await {
            if launch_with_license_cache && tokens.get_device_license().is_ok() {
                eprintln!(
                    "Device credential renewal failed; continuing with the stored device license. If Microsoft is unreachable, the offline license stored on this device is used."
                );
            } else {
                error.report();
                return ExitCode::FAILURE;
            }
        }
    }

    let code = match command {
        #[cfg(all(target_os = "linux", feature = "linux-keyring"))]
        SubCommand::KeyringSessionStop { .. } => unreachable!(),
        #[cfg(all(target_os = "linux", feature = "linux-keyring"))]
        SubCommand::KeyringUnlock { .. } => unreachable!(),
        #[cfg(all(target_os = "linux", feature = "linux-keyring"))]
        SubCommand::KeyringCreate { .. } => unreachable!(),
        SubCommand::ResolvePackage { .. } | SubCommand::InspectMsixvc2 { .. } => unreachable!(),
        #[cfg(all(target_os = "linux", feature = "msixvc2-stage"))]
        SubCommand::StageMsixvc2(_) => unreachable!(),
        #[cfg(target_os = "linux")]
        SubCommand::InstallBundle(..) | SubCommand::InstallPackage(..) => unreachable!(),
        #[cfg(target_os = "linux")]
        SubCommand::InstallStoreBundle(..) | SubCommand::InstallStorePackage(..) | SubCommand::UpdateStorePackage(..) | SubCommand::CheckPackageUpdate { .. } => unreachable!(),
        #[cfg(target_os = "linux")]
        SubCommand::InspectBundle(..) | SubCommand::InspectPackage(..) => unreachable!(),
        #[cfg(target_os = "linux")]
        SubCommand::PrepareBundleLaunch(..) | SubCommand::PreparePackageLaunch(..)
        | SubCommand::RunStoreBundle(..) | SubCommand::RunPackage(..) => unreachable!(),
        #[cfg(target_os = "linux")]
        SubCommand::BundleInstallSupport(..) | SubCommand::PackageInstallSupport(..) => unreachable!(),
        SubCommand::Download {
            product,
            market,
            dry_run,
        } => commands::download::run(&client, &tokens, product, market, dry_run).await,
        SubCommand::License {
            content_id,
            market,
            ciks,
        } => {
            commands::license::run(
                &client,
                &tokens,
                content_id,
                market.unwrap_or("neutral".to_string()),
                ciks,
            )
            .await
        }
        SubCommand::Library { json, market } => commands::library::run(&tokens, json, market).await,
        SubCommand::SavedAccounts { json, use_account, forget, enable } => {
            let changed=if enable {tokens.enable_saved_accounts()} else if let Some(name)=use_account {tokens.activate_saved_account(&name)} else if let Some(name)=forget {tokens.forget_saved_account(&name)} else {Ok(())};
            if let Err(error)=changed {error.report();return ExitCode::FAILURE;}
            match tokens.saved_account_status(){
                Ok((enabled,accounts,active))=>{if json {println!("{}",saved_account_json(enabled,accounts,active));}else{for name in accounts{println!("{name}");}}ExitCode::SUCCESS},
                Err(error)=>{error.report();ExitCode::FAILURE}
            }
        }
        SubCommand::Account { json } => print_account(json, tokens.account_users()),
        SubCommand::Profile { json, license } => commands::profile::run(&tokens, json, license).await,
        SubCommand::NativeSocial { action } => commands::native_social::run(&tokens,action).await,
        SubCommand::Social { .. } => commands::social::run(&tokens).await,
        SubCommand::GameActivity { title_id, json } => commands::game_activity::run(&tokens, title_id, json).await,
        SubCommand::Achievements { title_id, json } => commands::achievements::run(&tokens, title_id, json).await,
        SubCommand::Login { player, reauth } => commands::login::run(&client, &tokens, player, reauth).await,
        SubCommand::Logout { device, player } => commands::logout::run(&tokens, device, player).await,
        SubCommand::Extract {
            path,
            destination,
            market,
        } => {
            commands::extract::run(
                &client,
                &tokens,
                path,
                destination,
                market.unwrap_or("neutral".to_string()),
            )
            .await
        }
        SubCommand::ExtractEappx {
            path,
            destination,
            key_file,
        } => commands::extract_eappx::run(path, destination, key_file).await,
        SubCommand::Streaming {
            source,
            destination,
            selected_content_id,
            #[cfg(all(target_os = "linux", feature = "msixvc2-stage"))]
            fresh_msixvc2,
            progress_json,
            control_stdin,
            download_limit_kib,
            try_skip_ntfs,
            market,
            parallel,
        } => {
            msixvc::bandwidth::set_limit_kib(download_limit_kib);
            #[cfg(not(all(target_os = "linux", feature = "msixvc2-stage")))]
            let fresh_msixvc2 = false;
            commands::streaming::run_with_new_install(
                &client,
                &tokens,
                source,
                destination,
                try_skip_ntfs,
                parallel,
                market,
                progress_json,
                control_stdin,
                selected_content_id,
                fresh_msixvc2,
            )
            .await
        }
        #[cfg(unix)]
        SubCommand::Run {
            source,
            wine,
            exe,
            materialize_exe,
            materialize_chain,
            market,
            license_cache,
            offline,
        } => {
            commands::run::run(
                &client,
                &tokens,
                source,
                wine,
                exe,
                materialize_exe,
                materialize_chain,
                market,
                license_cache,
                offline,
                captured_provider.as_ref(),
            )
            .await
        }
        SubCommand::Clep { action } => match action {
            ClepAction::Generate {
                smbios,
                disk_serial,
            } => commands::clep::generate(smbios, disk_serial),
            ClepAction::Decrypt { data } => commands::clep::decrypt(data),
        },
        SubCommand::SpLicense { block } => commands::splicense::run(block),
        SubCommand::OfflinePc { set, confirm, license_cache } => {
            commands::offline_pc::run(&client, &tokens, set, confirm, license_cache.as_deref().map(std::path::Path::new)).await
        }
    };

    xodus::secrets::destroy_secrets();

    code
}

fn print_account(json: bool, users: Result<(Option<xodus::models::secrets::User>, Option<xodus::models::secrets::User>), xodus::tokens::store::TokenStoreError>) -> ExitCode {
    match users {
        Ok((store, player)) => {
            if json { println!("{}", account_json(store, player)); }
            else if let Some(user) = store { println!("{}", user.username); }
            else { println!("No stored Microsoft account"); }
            ExitCode::SUCCESS
        }
        Err(error) => { error.report(); ExitCode::FAILURE }
    }
}

fn account_json(store:Option<xodus::models::secrets::User>,player:Option<xodus::models::secrets::User>)->serde_json::Value{
    serde_json::json!({"stored":store.is_some(),"username":store.as_ref().map(|u|&u.username),"player":player.as_ref().map(|u|serde_json::json!({"username":u.username}))})
}
fn saved_account_json(enabled:bool,accounts:Vec<String>,active:Option<String>)->serde_json::Value{
    serde_json::json!({"enabled":enabled,"accounts":accounts,"active":active})
}

#[cfg(test)]
mod account_cli_tests {
    use super::*;
    #[test]
    fn account_cli_json_and_help_preserve_single_and_player_only_contract(){
        use clap::CommandFactory;
        let user=||xodus::models::secrets::User{username:"synthetic@example.invalid".into(),puid:"synthetic".into()};
        let single=account_json(Some(user()),None);assert_eq!(single["stored"],true);assert!(single["player"].is_null());
        let player=account_json(None,Some(user()));assert_eq!(player["stored"],false);assert_eq!(player["player"]["username"],"synthetic@example.invalid");
        let vault=saved_account_json(false,vec![],None);assert_eq!(vault["enabled"],false);
        let mut cmd=CliArgs::command();let mut help=vec![];cmd.find_subcommand_mut("saved-accounts").unwrap().write_long_help(&mut help).unwrap();let help=String::from_utf8(help).unwrap();assert!(help.contains("--enable"));assert!(help.contains("--use"));assert!(help.contains("--forget"));
        println!("SYNTHETIC_ACCOUNT_SINGLE {single}\nSYNTHETIC_ACCOUNT_PLAYER_ONLY {player}\nSYNTHETIC_SAVED {vault}\nSAVED_ACCOUNTS_HELP\n{help}");
    }
    #[test]
    fn saved_account_retention_is_explicit_and_mutations_are_exclusive(){
        assert!(matches!(CliArgs::try_parse_from(["xodus-cli","saved-accounts","--enable","--json"]).unwrap().command,Some(SubCommand::SavedAccounts{enable:true,..})));
        for args in [vec!["xodus-cli","saved-accounts","--enable","--use","a"],vec!["xodus-cli","saved-accounts","--enable","--forget","a"],vec!["xodus-cli","saved-accounts","--use","a","--forget","a"]]{assert!(CliArgs::try_parse_from(args).is_err());}
    }
}
