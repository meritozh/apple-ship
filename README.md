# apple-ship

Minimal Apple account, certificate, device, provisioning profile, local deploy,
and GitHub Actions CI shipping CLI for **macOS** and **iOS** (**GPUI**, **NSH**,
and **native Xcode** apps).

All signing assets — App Store Connect API Key (`.p8`), certificates (`.p12` +
passwords), and provisioning profiles — live in your own **private Git Vault
repository**. Nothing is stored in your macOS `login.keychain`: signing always
uses a disposable temporary keychain that is deleted on exit.

```bash
cargo install apple-ship --git https://github.com/meritozh/apple-ship --locked
```

## 1. Account & Private Git Vault

Create an empty private Git repository (e.g. `git@github.com:you/apple-ship-vault.git`),
then initialize it once with an App Store Connect API Key (`.p8`):

```bash
apple-ship account add personal \
  --vault git@github.com:you/apple-ship-vault.git \
  --issuer <ISSUER_UUID> \
  --key ~/Downloads/AuthKey_XXXXXXXXXX.p8 \
  --team <TEAM_ID>
```

On any other Mac, just point to the existing vault — everything is restored automatically:

```bash
apple-ship account add personal --vault git@github.com:you/apple-ship-vault.git
apple-ship account list
apple-ship account use personal
```

## 2. Certificates, Devices & Profiles

```bash
# Inspect vault vs App Store Connect
apple-ship cert list
apple-ship device list
apple-ship profile list

# Import an existing .p12 (recommended for Developer ID certs)
apple-ship cert import ~/Documents/certs/developerID_application.p12

# Sync / issue missing certs into the vault (Developer ID requires explicit --create)
apple-ship cert sync --type distribution
apple-ship cert sync --type mac-installer
apple-ship cert sync --type development

# Auto-detect connected physical iOS devices and register missing UDIDs
apple-ship device add

# Register Bundle ID if needed and sync provisioning profile into the vault
apple-ship profile sync --platform ios --channel development
apple-ship profile sync --platform ios --channel app-store
apple-ship profile sync --platform macos --channel app-store
```

## 3. Hot Reload Dev & Real Device Deploy (iOS & macOS)

For NSH apps, run hot reload locally using your Vault's `Apple Development`
certificate (in a disposable temp keychain, never modifying `login.keychain`):

```bash
apple-ship dev                          # macOS AppKit host with hot reload + vault signing
apple-ship dev --platform ios           # iOS Simulator with hot reload
apple-ship dev --no-hooks -- --fps      # skip pre_build hooks and forward flags to `nsh run`
```

### One-Command Real Device Deploy

From an app repo (`native` or `nsh` for iOS; `native`, `nsh`, or `gpui` for macOS):

```bash
apple-ship deploy                    # iOS: discovers device, registers UDID, syncs dev cert/profile, builds, installs & launches
apple-ship deploy --platform macos   # macOS: builds, signs, and opens the app
```

## 4. Local Build, Sign, Notarize & Upload

```bash
# macOS Developer ID notarized .dmg
apple-ship ship --platform macos --channel developer-id

# macOS App Store .pkg (add --upload to submit to TestFlight / App Store Connect)
apple-ship ship --platform macos --channel app-store --upload

# iOS App Store / TestFlight .ipa
apple-ship ship --platform ios --channel app-store --upload

# iOS Ad Hoc .ipa
apple-ship ship --platform ios --channel adhoc
```

## 5. GitHub Actions CI Setup (Vault Mode)

From the app repo:

```bash
apple-ship setup --platform macos --channel developer-id
apple-ship setup --platform macos --channel app-store
apple-ship setup --platform ios --channel app-store
```

`setup` syncs required certs/profiles into your vault, registers a reusable
read-only SSH Deploy Key on the vault repo, writes only two secrets
(`APPLE_VAULT_REPO` and `APPLE_VAULT_KEY`) to the app repo's GitHub Environment
`release`, and generates `.github/workflows/macos-ship.yml` or
`.github/workflows/ios-ship.yml`.

When certificates or profiles are rotated in the vault, all configured
repositories automatically pick them up on the next CI run without re-running
`setup`.

Legacy non-vault mode (`--cert <path.p12|dir>`) remains supported for backward
compatibility.

To regenerate a repository's workflow without modifying secrets:

```bash
apple-ship refresh --platform macos
apple-ship refresh --platform ios
```

## Optional `apple-ship.toml` (Hooks, Extensions & Capabilities)

Simple apps need no config file. For apps that require pre-build scripts, App
Extensions (e.g. Network Extension), or restricted capabilities, place an
`apple-ship.toml` in the app directory:

```toml
[hooks]
pre_build = [
  "./scripts/fetch-core.sh",
  "./scripts/build-extensions.sh",
]
# Optional platform-specific hooks:
# pre_build_macos = [...]
# pre_build_ios = [...]

[capabilities]
app_groups = ["group.com.example.app"]
network_extension = true
# extra = ["ICLOUD", "PUSH_NOTIFICATIONS"]

[[extensions]]
bundle_id = "com.example.app.PacketTunnel"
name = "Example Tunnel"
info_plists = [
  "apple/PacketTunnel/Info-iOS.plist",
  "apple/PacketTunnel/Info-macOS.plist",
]
```

- `hooks.pre_build` runs before every `deploy`, `ship`, `ci`, and `warm-cache` build (with `APPLE_SHIP_PLATFORM` / `APPLE_SHIP_CHANNEL` set and signing secrets stripped).
- `capabilities` are auto-enabled on Bundle IDs via App Store Connect API (and also auto-inferred from `nsh.json` entitlements); macOS `developer-id` automatically switches to `MAC_APP_DIRECT` profiles when restricted capabilities or extensions are present.
- `[[extensions]]` automatically sync additional Bundle IDs/profiles, pass all `--profile` flags to `nsh package` / `xcodebuild`, and keep extension `Info.plist` versions in sync during `apple-ship release`.

## Release

Bump the version in `Cargo.toml` / `nsh.json` / `project.yml`, commit, tag, and push:

```bash
apple-ship release patch
apple-ship release minor
apple-ship release major
apple-ship release v1.2.3
```