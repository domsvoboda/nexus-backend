# Building the backend

Use Linux, Node.js 22 or newer and the Rust version in `build-config.json`.
Native dependencies: a C/C++ toolchain, CMake, pkg-config, OpenSSL development headers, protobuf compiler, D-Bus development headers/daemon, GLib, Git, tar and xz.
Ubuntu 22.04 packages are `build-essential cmake pkg-config libssl-dev protobuf-compiler libdbus-1-dev dbus-daemon libglib2.0-0 tar xz-utils`.
The native Nexus Backend uses the launcher's sign-in UI, disables default features and enables `xodus-cli/msixvc2-stage` for verified fresh MSIXVC2 installs. Legacy MSIXVC streaming remains available. The legacy Electron build instead uses `--features xodus-cli/linux-keyring,xodus-service/linux-keyring` for the desktop keyring.

```sh
node --test scripts/ci/*.test.mjs
node scripts/test-backend.mjs
cargo build --locked --release --no-default-features --features xodus-cli/msixvc2-stage -p xodus-cli -p xodus-service
```

The native tests use synthetic credentials, loopback endpoints and private test buses. Do not run `xodus-service --help`: the service starts authentication instead of parsing help.

From a clean committed checkout, produce a package with:

```sh
node scripts/build-backend.mjs --work ../backend-build --output ../backend-release
```

The work and output directories must not exist. `--target-dir` selects a reusable Cargo cache; `--offline` requires dependencies already cached. CPU parallelism defaults to all available processors; `CARGO_BUILD_JOBS` overrides it.

Each architecture produces a binary archive containing `xodus-cli`, `xodus-service` and `LICENSE`, a corresponding-source archive with vendored dependencies and offline Cargo configuration, SHA-512 files, and a manifest binding the backend commit, build configuration, architecture and member hashes. Follow `recipe/BUILD.txt` in that source archive to build it offline.

Pushes and pull requests for `develop` and `main` run source contracts and account-free regressions without building packages. Candidate packaging requires an explicit dispatch on `main`. The native distribution targets Linux x86_64 on Ubuntu 22.04 (glibc 2.35). Legacy Electron packages retain their original architecture and filename conventions.

Promotion requires a successful main candidate and exact digest-bound human approval in `.github/release-validation.json`, including approved release notes. Native releases use `nexus-backend-v<version>` and `nexus-backend-<version>-linux-x86_64` assets. They require immutable releases enabled and are not marked Latest. The release workflow checks the uploaded draft against the tested assets before publishing without rebuilding. Electron tags (`backend-v<version>`), assets and Latest selection are not replaced. The SDK compatibility version is independent of the backend package version.

The native release promotion must be able to read the repository's immutable-releases setting. If `GITHUB_TOKEN` cannot read it, the workflow fails before creating a release. Do not add an administrator token to CI. After exact candidate approval is merged to official `main`, the approving maintainer can run `node scripts/ci/promote-candidate.mjs` from that clean, verified main checkout with their authenticated `gh` session. Set `GITHUB_REPOSITORY=domsvoboda/nexus-backend`, `GITHUB_REF=refs/heads/main`, `CANDIDATE_KIND=backend`, `CANDIDATE_RUN` to the approved run ID, and both `GITHUB_ACTOR` and `GITHUB_TRIGGERING_ACTOR` to the verified `gh api user --jq .login`. Set `APPROVE_RELEASE=true` only for the explicitly approved publication. This uses the same candidate, notes, digest and immutability checks as the workflow.
