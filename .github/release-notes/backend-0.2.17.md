# Nexus Backend 0.2.17

- The native Nexus launcher now uses one portable backend for sign-in, account status and game services on Linux x86_64.
- Checking account status does not create or modify a portable account store. Existing portable sign-ins are preserved.

When moving from the Electron launcher, sign in again in Nexus. System-keyring credentials are not imported.

Nexus is an independent project built on [Xodus](https://github.com/xodus-gaming/xodus), not an official Xodus release.
