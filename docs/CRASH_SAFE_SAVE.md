# Crash-safe KDBX saving

FlipPass writes a new database to `<database>.tmp` first. It does not touch the
existing `.kdbx` until the candidate has been fully written and synchronized.

## Commit protocol

1. Flush and close the completed candidate. Header and payload sync failures are
   fatal; a failed flush is never treated as a successful save.
2. If the destination already exists, copy it to `<database>.bak`, synchronize
   the backup, and compare the source and backup byte-for-byte.
3. Write and synchronize `<database>.txn`. This marker means that the
   destination may be in the middle of a replacement.
4. Copy `.tmp` over the destination, synchronize the destination, and compare
   the two files byte-for-byte.
5. Remove `.txn` only after the destination has been verified. Keep `.bak`
   as the previous known-good database.

The normal and experimental host-payload writers use the same host commit
callback. The save path intentionally avoids `storage_common_rename()` for the
database replacement because the Flipper storage implementation performs a
remove/copy/remove sequence on the SD filesystem.

## Startup recovery

Before FlipPass checks or opens a database, it checks for the matching
`.txn` marker. If present, it first tries to finish the save by copying the
fully synchronized `.tmp` candidate to the destination and verifying it. If
that cannot be completed, it restores the previous `.bak` and verifies that
copy. If neither source can be verified, FlipPass refuses to open the database
and leaves the sidecars in place for manual recovery.

Do not delete a matching `.tmp`, `.bak`, or `.txn` file while recovery is
pending. The file browser filters these sidecars out of the normal database
list.

Recovery and cleanup inspect transaction-marker state with the filesystem's
explicit status result. Only a confirmed `FSE_NOT_EXIST` permits removal of an
uncommitted `.tmp`; an SD-card or filesystem error preserves it. Copy and
comparison helpers also close every file handle after an attempted open,
including when the open itself fails.

## File management

Rename and delete both run recovery before operating on the selected database.
The delete path refuses to proceed while a transaction marker remains, then
removes the reserved `.tmp` and `.bak` sidecars along with the selected
database. This prevents a hidden recovery candidate from unexpectedly
reappearing after a user has deleted the database.

## Firmware validation still required

The source-level change should be built with the same uFBT/firmware SDK used
for the installed FAP. Validate on a disposable KeePass database before
relying on it for the only copy of a real vault:

- Save an existing database and reopen it in both FlipPass and KeePass.
- Interrupt a save after the transaction marker is created.
- Interrupt a save while the replacement copy is in progress.
- Restart and confirm recovery completes from `.tmp`, or restores `.bak`
  when the candidate is unavailable.
- Repeat with a new database that has no previous destination.
- Exercise rename and delete with a pending transaction; recovery must run before either operation, and deletion must remove the reserved save sidecars.
- Check both the standard writer and the optional
  `FLIPPASS_BUILD_SAVE_WRITER_HOST_PAYLOAD=1` build.

This document describes the intended transaction contract; it is not a claim
that power-loss testing or a firmware build has already been performed.
