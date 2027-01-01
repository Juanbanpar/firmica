# firmica-local-tls

Per-user `NameConstraints`-locked loopback HTTPS (`localhost` / `127.0.0.1`)
identity provisioning, Firefox/NSS profile discovery, and cross-platform
per-user browser/OS trust-store management.

## Security Model

- Generates a unique per-user issuing CA with **critical** `NameConstraints`
  restricted strictly to `DNS:localhost` and `IP:127.0.0.1/255.255.255.255`.
- Discards the issuing CA private key immediately after signing the loopback
  server leaf certificate (only the server key is persisted with `0600` /
  user-only DACL permissions and symlink/ACL refusal).
- Per-user trust installation (`browser_trust`) refuses any certificate lacking
  verified loopback-only `NameConstraints` and never requires root or
  Administrator privileges:
  - **Linux**: host, Flatpak, and Snap Chromium NSS (`cert9.db`) + Firefox /
    LibreWolf / Zen SQL profiles via `certutil`.
  - **macOS**: user login Keychain via `/usr/bin/security`.
  - **Windows**: `CurrentUser\Root` via `certutil.exe -user`.

## Optional Features

- `cli`: enables `clap::Subcommand` derives on `local_tls::Command` and
  `local_tls::OriginCommand`.

## License

EUPL-1.2
