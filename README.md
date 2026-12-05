# apple-ship

One command to configure GitHub Actions CI for shipping a macOS **GPUI**,
**NSH**, or **native Xcode** app. Run it **in the app repository**, not as
install-time setup for this tool.

Packaging never runs on your laptop. `setup` writes the workflow and GitHub
secrets; `ci` runs only on a `macos-*` runner. No `apple-ship.toml` or
hand-written `Info.plist` is required — metadata and version are read directly
from `Cargo.toml` (for GPUI) or `project.yml`/Xcode project (for native).

```bash
cargo install apple-ship --git https://github.com/meritozh/apple-ship --locked
```

From the app repo:

```bash
apple-ship setup --channel developer-id --cert ~/Documents/certs
apple-ship setup --channel app-store --cert ~/Documents/certs
```

`--cert` may be a `.p12` or a folder. A folder is scanned for `.cer`/`.crt`/`.pem`
whose subject matches the channel; the sibling `.p12` is used. `--channel` selects
which certificate is required:

| Channel | Required certificate | Result |
|---|---|---|
| `developer-id` | Developer ID Application | Notarized `.dmg` on tag / workflow_dispatch |
| `app-store` | Apple Distribution | `.pkg` (not implemented in v0.1) |

A file that does not contain that certificate is an error. Passwords are
prompted on a TTY (hidden). Non-TTY: `--password-stdin`.

Kind is auto-detected from the repository. Pass `--kind gpui|nsh|native` to skip
detection.

`setup` writes `.github/workflows/macos-ship.yml` (a thin caller referencing
this repository's reusable workflow `reusable-ship.yml@main`) and stores the
cert in the GitHub Environment `release`. Commit and push the workflow, then
dispatch **macOS Ship** on GitHub (or push a `v*` tag for Developer ID).

Because the build and release steps live in `reusable-ship.yml@main`, updates
to GitHub Actions dependencies in `apple-ship` take effect automatically across
all repositories without modifying their workflow files.

To migrate an older repository's workflow to the reusable workflow without
re-uploading certificates:

```bash
apple-ship refresh
```

`apple-ship ci` is the job body. It exits unless `GITHUB_ACTIONS=true`.

## GPUI projects

For GPUI projects, `apple-ship` reads the version, package, and binary name
directly from `Cargo.toml` (supporting both single-crate repos and Cargo
workspaces). If an `Info.plist` exists in the repo, it is used and stamped with
the `Cargo.toml` version; otherwise a standard `Info.plist` is generated
automatically during CI bundling. Optional overrides can be placed in
`[package.metadata.apple-ship]` (`bundle_id`, `product_name`).

## NSH projects

For NSH projects, `reusable-ship.yml` automatically pins the NSH CLI version to
match the `nsh-core` (or `nsh-base`) version locked in `Cargo.lock` (falling
back to `Cargo.toml`, or `latest` for pure TSX apps). Future upstream NSH
releases therefore will not break packaging. Pass `nsh-version` to the reusable
workflow to override.

## Release

After setup, bump the version in `Cargo.toml` (or `project.yml` for native),
commit, tag, and push:

```bash
apple-ship release patch
apple-ship release minor
apple-ship release major
apple-ship release v1.2.3
```

Developer ID `setup` also stores notarization credentials (Apple ID +
app-specific password, or `--api-key` / `--api-issuer`).
