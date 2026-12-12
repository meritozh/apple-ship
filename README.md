<p align="center">
  <img src="assets/logo.svg" width="96" height="96" alt="apple-ship logo" />
</p>

<h1 align="center">apple-ship</h1>

<p align="center">
  Minimal CLI to manage Apple signing assets, deploy locally, and ship macOS &amp; iOS apps (GPUI, NSH, native Xcode) via GitHub Actions.
</p>

---

All signing assets (`.p8` API key, `.p12` certs + passwords, provisioning profiles) live in your own **private Git Vault repo**. Nothing is written to macOS `login.keychain` — signing always runs in a disposable temporary keychain.

## Install

```bash
cargo install apple-ship --git https://github.com/meritozh/apple-ship --locked

# Optional: zsh completions
apple-ship completions zsh > ~/.zfunc/_apple-ship
```

## Quick Start

### 1. Connect your Apple account & private Git Vault (once)

```bash
# First time (initializes an empty private Git repo; Team ID is auto-detected)
apple-ship account add personal \
  --vault git@github.com:you/apple-ship-vault.git \
  --issuer <ISSUER_UUID> \
  --key ~/Downloads/AuthKey_XXXXXXXXXX.p8

# On any other Mac (restores everything automatically)
apple-ship account add personal --vault git@github.com:you/apple-ship-vault.git
```

### 2. Sync certificates, devices & profiles

```bash
apple-ship cert import ~/path/to/existing.p12   # import existing .p12 (e.g. Developer ID)
apple-ship cert sync --type all                 # issue any missing certs into the vault
apple-ship device add                           # auto-register connected physical iOS devices
apple-ship profile sync --platform ios --channel app-store
```

### 3. Develop, deploy & ship locally

Run inside any app repo (pass `--dir <subdir>` or `cd` into a subdirectory for monorepos):

```bash
apple-ship dev                                  # NSH hot reload (macOS signed via vault; --platform ios for simulator)
apple-ship deploy                               # build, sign, install & launch on connected iOS device (--platform macos for Mac)
apple-ship ship --platform macos --channel developer-id
apple-ship ship --platform ios --channel app-store --upload
```

### 4. Configure GitHub Actions CI & release

```bash
# Syncs vault assets, registers a read-only vault deploy key, writes 2 secrets, and generates workflow
apple-ship setup --platform macos --channel developer-id --clean
apple-ship setup --platform ios --channel app-store

# Bump version, commit, tag, and push to trigger CI
apple-ship release patch
```

## Optional `apple-ship.toml`

Simple apps need no config file. For apps with pre-build scripts, App Extensions, or restricted capabilities, add `apple-ship.toml` in the app directory:

```toml
[hooks]
pre_build = ["./scripts/fetch-core.sh", "./scripts/build-extensions.sh"]

[capabilities]
app_groups = ["group.com.example.app"]
network_extension = true

[[extensions]]
bundle_id = "com.example.app.PacketTunnel"
name = "Example Tunnel"
info_plists = ["apple/PacketTunnel/Info-iOS.plist", "apple/PacketTunnel/Info-macOS.plist"]
```