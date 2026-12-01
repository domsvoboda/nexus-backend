**For Nexus Launcher 0.6.0 only.** Nexus Launcher 0.6.0 is not released yet. If you use the older Electron launcher (0.5.1), stay on backend 0.2.16. Do not install this update.

- Added optional zero-copy mounting for licensed DLC. On systems with FUSE support, Nexus reads the installed assets directly instead of creating a temporary copy. No Btrfs or reflink support is required.
- When the FUSE view is unavailable, Nexus still uses a private copy. Zero-copy mounting requires an updated Standard or CachyOS runtime.
