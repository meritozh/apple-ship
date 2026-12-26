<p align="center">
  <img src="assets/logo.png" alt="apple-ship" width="720" />
</p>

<p align="center">
  Minimal CLI to sign, deploy, and ship macOS &amp; iOS apps (GPUI, NSH, native Xcode) — locally or via GitHub Actions.
</p>

All signing assets (API key, certificates, provisioning profiles) live in your own **private Git Vault** and are loaded into a disposable temporary keychain, never touching macOS `login.keychain`.

## Install

```bash
cargo install apple-ship --git https://github.com/meritozh/apple-ship --locked
```

## Usage

### 1. Connect your Apple account & Vault (once)

```bash
# First time: initialize an empty private Git repo as your vault
apple-ship account add personal \
  --vault git@github.com:you/apple-ship-vault.git \
  --issuer <ISSUER_UUID> \
  --key ~/Downloads/AuthKey_XXXXXXXXXX.p8

# On another Mac: restore automatically from the vault
apple-ship account add personal --vault git@github.com:you/apple-ship-vault.git
```

> Have an existing `.p12` certificate (e.g. Developer ID)? Import it once with `apple-ship cert import <path/to/cert.p12>`.

### 2. Develop, deploy & ship locally

Run inside your app repo (certs, devices, and profiles are synced automatically):

```bash
apple-ship dev                                                    # run with hot reload
apple-ship deploy                                                 # build, sign & run on connected iOS device (--platform macos,ios for both)
apple-ship ship --platform macos --channel developer-id           # build, sign & package locally
apple-ship ship --platform macos,ios --channel app-store --upload # build, sign & upload both platforms to TestFlight / App Store
```

### 3. Ship via GitHub Actions

```bash
apple-ship setup --platform macos --channel developer-id    # configure vault deploy key, secrets & CI workflow
apple-ship release patch                                    # bump version, tag & push to trigger CI
```

Run `apple-ship --help` for full commands (`account`, `cert`, `device`, `profile`, `refresh`, `completions`, etc.) and options.
