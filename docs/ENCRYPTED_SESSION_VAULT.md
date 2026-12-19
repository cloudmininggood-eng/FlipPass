# Encrypted session vault and low-memory editing

FlipPass can keep large field values in an encrypted session vault rather than retaining all of their plaintext or ciphertext records in RAM. When heap pressure requires it, the RAM-backed vault can be promoted to an encrypted SD-card file:

/ext/apps_data/flippass/session.bin

## Creating and editing databases

New-database creation and database mutations (adding or editing groups, entries, and custom fields) are allowed to promote the field-data vault to /ext. The vault remains RAM-backed during normal operation; FlipPass promotes it when the proactive memory-pressure check fires or when a vault write / model allocation needs a retry. If the initial RAM vault allocation fails during new-database creation or an edit, FlipPass can start the session vault directly on /ext instead.

The serialized XML used by the save pipeline is also staged in its own encrypted SD-card scratch vault:

/ext/apps_data/flippass/save_xml.bin

Temporary session and save-scratch files are cleaned up when their vaults are released.

## What this does and does not move

The encrypted vault stores large field payloads and deferred UUID / field values. It is not general-purpose swap and does not move every allocation to the SD card.

These still require RAM:

- Group, entry, and custom-field structures and their arena-backed names / metadata.
- Active editor/UI state, indexes, parser state, and cryptographic working buffers.
- Save-plugin workspaces and other allocations that require a contiguous heap block.

Consequently, /ext promotion reduces memory pressure and fragmentation but cannot guarantee that every database or edit will succeed. Large metadata-heavy databases can still exhaust RAM. A writable microSD card with free space is required for the file-backed vault; without it, FlipPass continues with RAM until it cannot proceed.

The session vault is temporary working storage, not the KDBX database itself or a second persistent database copy. Its records are encrypted using a randomly generated per-vault session key held in RAM.
