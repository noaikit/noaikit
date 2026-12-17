# Security policy

## Reporting a vulnerability

Email [security@noaikit.com](mailto:security@noaikit.com) privately. Include
the NoAIKit version, OS, filesystem, impact and steps to reproduce with
disposable data. Keep passphrases, recovery keys, real vaults and sensitive
logs out of the report. Please avoid public issues for undisclosed flaws.

The supported release series is **v0.1.x**. Use the latest patch in that series.

## What a completed lock protects

VLK2 encrypts and authenticates regular file contents, relative paths (including
filenames) and file permission bits. A local AI coding agent, MCP server or OS
indexer with ordinary filesystem access can read the locked files, but needs
the credentials to decrypt them. This assumes a trustworthy host and CLI, a
strong passphrase and a private recovery key.

File counts and approximate sizes remain visible. Directory permissions, ACLs
and extended attributes are outside the format. A writer can delete or roll
back files. `verify` checks the blobs present and cannot prove that none are
missing or stale.

## Operating limits

- **Unlocked files are plaintext.** Local processes can read or copy them,
  including during timed access. Locking cannot retract earlier copies, protect
  terminal output or stop malware from capturing a credential or key in memory.
- **Keep the hidden `.noaikit` metadata with all the `.nklock` files.** To
  restore them you need that metadata and either the passphrase or the recovery
  key. A recovery key alone cannot replace lost metadata. Save the key offline
  and separately after each fresh lock. Keep independent backups.
- **Timed relocking is best effort.** Sleep, shutdown, a stopped helper, open
  files or insufficient space can leave plaintext behind. Check after expiry.
  Close other writers and run `noaikit lock FOLDER` if overdue. For interrupted
  writes, follow the [recovery instructions](README.md#interrupted-operations).
- **Removal does not securely wipe disk blocks.** Snapshots, backups, caches
  and other copies may retain plaintext.

NoAIKit has not received an independent security audit.
