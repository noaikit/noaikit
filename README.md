# VaultLock

VaultLock encrypts regular files in a local folder in place. Use the CLI or the Wails v3 tray app to lock a folder, browse encrypted files, or restore them. No account or remote service is required.

**Try a disposable folder first.** Keep an independent backup. Locking removes the original files. Close editors and sync clients before changing a vault. Save the recovery key somewhere offline, separate from the folder. Without the passphrase or recovery key **and** the corresponding metadata, VaultLock cannot recover the files.

## Build and test

Use Go 1.26 or newer. The CLI needs no desktop libraries. The race detector needs cgo and a supported native compiler. On macOS install Xcode. If the active command-line SDK and linker disagree, set `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer` and export `SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"` in the same shell.

```sh
go mod download
go build -trimpath -o bin/vaultlock ./cmd/vaultlock
go test -race ./...
go vet ./...
```

The Go suite exercises chunk boundaries, nested paths, permissions, wrong credentials, rotation, recovery, read-only operations, corruption, concurrent operations, interrupted writes and timers. A separate process test starts the real timer helper, edits a file, and verifies the relocked content. The desktop service tests run on macOS and Windows or with the desktop build tag. On Unix, run `python3 scripts/compat.py /path/to/original-cli bin/vaultlock` to check both directions against the supplied single-file CLI. This test uses temporary folders, random credentials and a pseudo-terminal.

## CLI

```sh
mkdir -p demo/secrets
printf 'example data\n' > demo/secrets/note.txt
bin/vaultlock lock demo
bin/vaultlock list demo
bin/vaultlock view demo secrets/note.txt
bin/vaultlock verify demo
bin/vaultlock passwd demo
bin/vaultlock unlock demo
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

A detached helper receives the passphrase through an anonymous pipe, clears it after opening the vault, and holds the master key in RAM until relock. The folder retains its wrapped `.vaultlock` and a temporary `.vaultlock.ttl` containing a deadline and random session ID. A manual relock invalidates the pending timer. Timed access requires a fully locked folder. If other files or interrupted writes are present, inspect them and use an ordinary unlock first. During timed access, vault commands other than an early lock are blocked so another session cannot hold up the timer. Avoid running the original blueprint CLI on a timed folder.

**While unlocked, files are readable by local processes.** A timer cannot run during shutdown. Sleep, logout, a killed helper, a moved folder, concurrent edits, insufficient disk space or locked files can delay or prevent relocking. Check the folder after expiry. If the timer is overdue, close other programs and run `lock FOLDER` with the current passphrase. If relock was interrupted after encryption began, follow the recovery steps below.

## Desktop

On macOS run `scripts/build-macos.sh`, then open `bin/VaultLock.app`. The script builds a local ad hoc signed bundle. Distribution signing and notarization require separate credentials. On Windows run `go build -tags production -ldflags="-H windowsgui -s -w" -o bin/VaultLockDesktop.exe ./cmd/vaultlock-desktop` with WebView2 installed. For a Linux desktop build, install Wails v3's native GTK/WebKit dependencies and build with `-tags "desktop production"`.

Drop a folder into the window or choose it from the picker. Adding one folder opens its action dialog. The session dashboard tracks folders and countdowns. **Browse** shows encrypted paths and previews UTF-8 text or PNG, JPEG, GIF and WebP files up to 8 MiB in memory. Close the viewer to release the key. The session expires after five minutes. Closing the window keeps the tray menu available. Quit from the tray.

A fresh lock displays the recovery key once. **Copy** defaults to clearing the key after 30 seconds or on normal app exit. Uncheck the option before copying to leave it on the clipboard. Each new copy resets the timer. Closing the recovery dialog leaves the timer running. VaultLock checks that the clipboard still contains the key before clearing it. Clipboard history and synced devices may retain copies. **Print / Save** shows a warning before you can open the system print dialog. Only use trusted printers and secure offline storage.

## File manager actions

Install the CLI at a stable path before registering the actions. Both actions open a terminal so credentials stay interactive.

- **Finder** — With Swift installed, run `swift installers/install-finder.swift "$PWD/bin/vaultlock"`. This writes **Lock with VaultLock** and **Unlock with VaultLock** workflows under `~/Library/Services`. Enable them in the Services settings if necessary. Finder may request permission to control Terminal. Pass a directory as the second argument to stage the workflows elsewhere. Remove the two named workflows to uninstall.
- **Explorer** — In PowerShell run `./installers/install-explorer.ps1 -Cli 'C:\Tools\vaultlock.exe'`. Add `-WhatIf` to preview changes. The script registers per-user folder verbs under `HKCU\Software\Classes\Directory\shell`. On Windows 11 check **Show more options**. Run the script with `-Uninstall` to remove both entries.

## Interrupted operations

1. Stop other writers. Back up the complete folder including hidden files and temporary files.
2. If a lock or unlock failed, retry `unlock FOLDER` with the original credential. This restores the plaintext state. Check the restored files before locking again.
3. VaultLock checks destinations before writing, authenticates complete temporary blobs before promoting them and checks recoverable partial writes against existing data. It checks the restored files again before removing encrypted originals. A valid staged timer left by an interrupted unlock is cleared on the next ordinary unlock. It preserves conflicting destinations and unrecognized fragments. If it reports a conflict, keep both copies and inspect them before moving the conflicting file aside. Never delete the only copy of metadata or ciphertext.

Use a local filesystem with enough free space for a full restore. VaultLock first tries a hard link. On filesystems without hard links, including exFAT and FAT32, it tries an atomic rename that refuses to replace an existing file. If that operation is also unsupported, it exclusively creates the destination and streams authenticated data again. This last path can temporarily require an extra file’s worth of space and expose a partial file if interrupted. Preserve any partial file for inspection before retrying. VaultLock rechecks all outputs before removing ciphertext. On macOS FAT volumes it recognizes AppleDouble metadata companions. Filesystem limits on file size and permissions still apply. Symlinks, special files, filesystem roots and reserved vault names are rejected on lock. Empty directories, directory permissions, timestamps, ACLs, extended attributes and hard-link relationships are outside VLK2. POSIX file permission bits are restored where supported.

## Format and limits

The original VLK2 layout is preserved in `internal/vault/format.go`. The JSON metadata holds two independent wraps of one random 32-byte master key. Argon2id uses **3 passes, 65,536 KiB and 4 lanes**. A fresh 20-byte recovery secret is encoded as eight Base32 groups. Rotation uses a new 32-byte passphrase salt.

Each random 16-byte file ID names one hex `.vlock` blob. The prefix contains `VLK2`, a 16-byte nonce prefix and a big-endian encrypted-header length. XChaCha20-Poly1305 uses counter zero for the encrypted path and mode. Content starts at counter one, in 64 KiB chunks with a one-byte final flag and four-byte big-endian ciphertext length. The original nonce construction, domain strings and associated data are unchanged.

File counts and approximate sizes remain visible. VLK2 has no authenticated inventory, so a complete blob deletion or rollback cannot be detected by verifying the remaining blobs alone. File removal does not securely erase previous disk blocks, snapshots or backups. The code clears owned key buffers, but managed runtime strings, OS memory, swap and clipboard copies can outlive the operation. This project has not received an independent security audit.

## Release snapshots

With GoReleaser v2 installed, run the following from the repository root. The configuration creates local archives with SHA-256 checksums. Publishing is disabled.

```sh
goreleaser check
goreleaser release --snapshot --clean
(cd dist && shasum -a 256 -c checksums.txt)
```

Targets are macOS and Linux on arm64 and amd64, plus Windows on amd64. Each archive includes the CLI, this guide and the installer scripts.
