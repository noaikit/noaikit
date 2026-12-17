# NoAIKit

[NoAIKit](https://noaikit.com) is a local-first counter-AI suite. **Tool #1, folder encryption**, encrypts regular files in place. Use the CLI or the Wails v3 tray app to lock a folder, browse encrypted files, or restore them. No account or remote service is required.

**Try a disposable folder first.** Keep an independent backup. Locking removes the original files. Close editors and sync clients before changing a vault. Save the recovery key somewhere offline, separate from the folder. Recovery requires the metadata file and either the passphrase or the recovery key.

## Install the CLI

Download the archive for your platform from [GitHub Releases](https://github.com/noaikit/noaikit/releases), check its SHA-256 digest against `checksums.txt`, then extract it. On Windows amd64, the [site's PowerShell tab](site/index.html) also provides a download with the v0.1.0 ZIP digest pinned.

On macOS you can use Homebrew.

```sh
brew install --cask noaikit/tap/noaikit
noaikit --help
```

On macOS and Linux, review [scripts/install.sh](scripts/install.sh) and run it with `sh scripts/install.sh` from this checkout. Once the site is deployed, the same script is available at `https://noaikit.com/install.sh`.

```sh
curl -q -fsSL --proto '=https' https://noaikit.com/install.sh -o install.sh
less install.sh
sh install.sh
```

The installer selects the latest release by default. Use `NOAIKIT_VERSION=v0.1.0 sh install.sh` to pin a release. It requires curl, tar and either sha256sum or shasum. The SHA-256 check detects a damaged or mismatched download. Both the archive and manifest rely on the same GitHub release account.

Regular users install to `$HOME/.local/bin` without sudo. Add it to your PATH if needed. Root installs to `/usr/local/bin`. Set `NOAIKIT_INSTALL_DIR` to an absolute path to override the destination.

The macOS alpha has no Developer ID signature or Apple notarization. Gatekeeper may block the downloaded binary. The cask leaves quarantine settings intact. You can also build locally.

### Upgrading from v0.1.0-alpha

NoAIKit uses `.noaikit` for metadata and `.nklock` for encrypted files. The VLK2 bytes are unchanged. **Do not run a fresh lock on a folder still encrypted under the old names.** NoAIKit does not automatically migrate it.

Back up the entire folder, including hidden files. Finish any pending timer or interrupted operation with the old CLI. Use that CLI to unlock a working copy, check the restored files, then lock the plaintext folder with NoAIKit and save the new recovery key. Keep the backup and old key until you verify the new folder.

## Build and test

Use Go 1.26 or newer. The CLI needs no desktop libraries. The race detector needs cgo and a supported native compiler. On macOS install Xcode. If the active command-line SDK and linker disagree, set `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer` and export `SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"` in the same shell.

```sh
go mod download
go build -trimpath -o bin/noaikit ./cmd/noaikit
go test -count=1 -race ./...
go vet ./...
go build ./...
```

The Go suite exercises chunk boundaries, nested paths, permissions, wrong credentials, rotation, recovery, read-only operations, corruption, concurrent operations, interrupted writes and timers. A separate process test starts the real timer helper, edits a file, and verifies the relocked content. The desktop service tests run on macOS and Windows or with the desktop build tag. On Unix, run `python3 scripts/compat.py /path/to/original-cli bin/noaikit` to check both directions against the original single-file CLI or the v0.1.0-alpha CLI. The test renames only the metadata and blob files between runs. It uses temporary folders, random credentials and a pseudo-terminal.

### Native smoke tests

- On macOS, place the installed CLI on PATH and run `scripts/smoke-macos.sh` with Swift and Python 3 available. It uses temporary credentials, checks the timed relock and recovery, and stages both Finder workflows outside your Services folder.
- On Windows with WebView2, build the CLI and [desktop](#desktop) in separate directories. Run `.\scripts\smoke-windows.ps1 -Cli .\bin\noaikit.exe -Desktop .\bin\desktop\NoAIKit.exe` in an interactive terminal. Follow the prompts to unlock the disposable folder in the desktop app. Explorer registration uses `-WhatIf` by default. Add `-TestRegistration` on a clean test account to install, inspect and remove both verbs. The test refuses to replace existing registrations.

## CLI

These examples use the local build. For an installed CLI, replace `bin/noaikit` with `noaikit`.

```sh
mkdir -p demo/secrets
printf 'example data\n' > demo/secrets/note.txt
bin/noaikit lock demo
bin/noaikit list demo
bin/noaikit view demo secrets/note.txt
bin/noaikit verify demo
bin/noaikit passwd demo
bin/noaikit unlock demo
```

| Command | Effect |
| --- | --- |
| `lock FOLDER` | Prompt twice for a new passphrase and display a one-time recovery key. During a timed unlock, enter the current passphrase to relock immediately. |
| `list FOLDER` | Read and authenticate headers, then print sorted relative paths. |
| `view FOLDER PATH` | Stream the selected file to stdout. Prompts go to stderr. Earlier authenticated chunks may be emitted before a later failure. Check the exit status. |
| `verify FOLDER` | Authenticate headers and all chunks of every present blob. |
| `passwd FOLDER [--recovery]` | Authenticate with the current passphrase or recovery key. Replace only the passphrase salt and wrap. Previously saved copies of the old metadata still work with the old passphrase. |
| `unlock FOLDER` | Verify and restore files to disk, then remove the encrypted blobs and metadata. A subsequent fresh lock generates a new recovery key. |
| `recover FOLDER` | Restore to disk using the recovery key. |
| `unlock FOLDER --ttl 15m` | Restore to disk for a positive Go duration, then encrypt the current contents with the same master key and recovery credentials. |

Credentials are read from a terminal with echo disabled. Avoid recording the terminal, redirecting recovery output, or piping sensitive file contents into logs.

### Timed access

A detached helper receives the passphrase through an anonymous pipe, clears it after opening the vault, and holds the master key in RAM until relock. The folder retains its wrapped `.noaikit` and a temporary `.noaikit.ttl` containing a deadline and random session ID. A manual relock invalidates the pending timer. Timed access requires a fully locked folder. If other files or interrupted writes are present, inspect them and use an ordinary unlock first. During timed access, vault commands other than an early lock are blocked so another session cannot hold up the timer. Use only the same version of NoAIKit until the timer finishes.

**While unlocked, files are readable by local processes.** A timer cannot run during shutdown. Sleep, logout, a killed helper, a moved folder, concurrent edits, insufficient disk space or locked files can delay or prevent relocking. Check the folder after expiry. If the timer is overdue, close other programs and run `lock FOLDER` with the current passphrase. If relock was interrupted after encryption began, follow the recovery steps below.

## Desktop

On macOS run `scripts/build-macos.sh`, then open `bin/NoAIKit.app`. The script builds a local ad hoc signed bundle. Distribution signing and notarization require separate credentials. On Windows run `go build -tags production -ldflags="-H windowsgui -s -w" -o bin/desktop/NoAIKit.exe ./cmd/noaikit-desktop` with WebView2 installed. Keep the desktop executable in a separate directory from the CLI because Windows normally treats `NoAIKit.exe` and `noaikit.exe` as the same name. For a Linux desktop build, install Wails v3's native GTK/WebKit dependencies and build with `-tags "desktop production"`.

Drop a folder into the window or choose it from the picker. Adding one folder opens its action dialog. The session dashboard tracks folders and countdowns. **Browse** shows encrypted paths and previews UTF-8 text or PNG, JPEG, GIF and WebP files up to 8 MiB in memory. Close the viewer to release the key. The session expires after five minutes. Closing the window keeps the tray menu available. Quit from the tray.

A fresh lock displays the recovery key once. **Copy** defaults to clearing the key after 30 seconds or on normal app exit. Uncheck the option before copying to leave it on the clipboard. Each new copy resets the timer. Closing the recovery dialog leaves the timer running. NoAIKit checks that the clipboard still contains the key before clearing it. Clipboard history and synced devices may retain copies. **Print / Save** shows a warning before you can open the system print dialog. Only use trusted printers and secure offline storage.

## File manager actions

Install the CLI at a stable path before registering the actions. Finder and Explorer show **NoAIKit: Lock Folder** and **NoAIKit: Unlock Folder**. Both actions open a terminal so credentials stay interactive.

- **Finder** — With Swift installed, run `swift installers/install-finder.swift "$PWD/bin/noaikit"`. This writes both workflows under `~/Library/Services`. Enable them in the Services settings if necessary. Finder may request permission to control Terminal. Pass a directory as the second argument to stage the workflows elsewhere. Remove the two named workflows to uninstall.
- **Explorer** — In PowerShell run `./installers/install-explorer.ps1 -Cli 'C:\Tools\noaikit.exe'`. Add `-WhatIf` to preview changes. The script registers per-user folder verbs under `HKCU\Software\Classes\Directory\shell`. On Windows 11 check **Show more options**. Run the script with `-Uninstall` to remove both entries.

## Interrupted operations

1. Stop other writers. Back up the complete folder including hidden files and temporary files.
2. If a lock or unlock failed, retry `unlock FOLDER` with the original credential. This restores the plaintext state. Check the restored files before locking again.
3. NoAIKit checks destinations before writing, authenticates complete temporary blobs before promoting them and checks recoverable partial writes against existing data. It checks the restored files again before removing encrypted originals. A valid staged timer left by an interrupted unlock is cleared on the next ordinary unlock. It preserves conflicting destinations and unrecognized fragments. If it reports a conflict, keep both copies and inspect them before moving the conflicting file aside. Never delete the only copy of metadata or ciphertext.

Use a local filesystem with enough free space for a full restore. NoAIKit first tries a hard link. On filesystems without hard links, including exFAT and FAT32, it tries an atomic rename that refuses to replace an existing file. If that operation is also unsupported, it exclusively creates the destination and streams authenticated data again. This last path can temporarily require an extra file’s worth of space and expose a partial file if interrupted. Preserve any partial file for inspection before retrying. NoAIKit rechecks all outputs before removing ciphertext. On macOS FAT volumes it recognizes AppleDouble metadata companions. Filesystem limits on file size and permissions still apply. Symlinks, special files, filesystem roots and reserved vault names are rejected on lock. Empty directories, directory permissions, timestamps, ACLs, extended attributes and hard-link relationships are outside VLK2. POSIX file permission bits are restored where supported.

## Format and limits

The original VLK2 layout is preserved in `internal/vault/format.go`. The JSON metadata holds two independent wraps of one random 32-byte master key. Argon2id uses **3 passes, 65,536 KiB and 4 lanes**. A fresh 20-byte recovery secret is encoded as eight Base32 groups. Rotation uses a new 32-byte passphrase salt.

Each random 16-byte file ID names one hex `.nklock` blob. The prefix contains `VLK2`, a 16-byte nonce prefix and a big-endian encrypted-header length. XChaCha20-Poly1305 uses counter zero for the encrypted path and mode. Content starts at counter one, in 64 KiB chunks with a one-byte final flag and four-byte big-endian ciphertext length. The original nonce construction, domain strings and associated data are unchanged.

File counts and approximate sizes remain visible. VLK2 has no authenticated inventory, so a complete blob deletion or rollback cannot be detected by verifying the remaining blobs alone. File removal does not securely erase previous disk blocks, snapshots or backups. The code clears owned key buffers, but managed runtime strings, OS memory, swap and clipboard copies can outlive the operation. This project has not received an independent security audit.

## Releases

To preview a release locally with GoReleaser v2.20.6, run these commands from the repository root. Snapshot mode replaces `dist/` and skips publishing.

```sh
goreleaser check
goreleaser release --snapshot --clean
(cd dist && shasum -a 256 -c checksums.txt)
```

Targets are macOS and Linux on arm64 and amd64, plus Windows on amd64. Each archive includes the CLI, this guide, the [MIT license](LICENSE), the [security policy](SECURITY.md) and the file manager installers. Report vulnerabilities privately to security@noaikit.com.

Pushing a tag matching `v*` (for example, `v0.1.0`) to `noaikit/noaikit` runs [the release workflow](.github/workflows/release.yml). It publishes the CLI archives and `checksums.txt` to GitHub Releases and updates `Casks/noaikit.rb` in `noaikit/homebrew-tap`. Desktop builds are separate.

The `HOMEBREW_TAP_TOKEN` Actions secret in `noaikit/noaikit` needs Contents read and write access to the tap. The workflow uses the built-in `GITHUB_TOKEN` for the main repository.

### Static site

The tracked `site/` directory is separate from CLI archives. Keep its installer identical to `scripts/install.sh`. When changing the inline script, update the SHA-256 hash in the page's Content Security Policy. Check the Windows ZIP digest and all download links against the published release before updating them.

After committing site changes, package the files at the archive root. Run this after any GoReleaser command that cleans `dist/`.

```sh
cmp scripts/install.sh site/install.sh
mkdir -p dist
git -c tar.umask=0022 archive --format=tar.gz -o dist/noaikit-site.tar.gz HEAD:site
```

Extract into the HTTPS document root. Serve `/install.sh` as a static file and allow `/.well-known/security.txt` through any hidden-file rules.
