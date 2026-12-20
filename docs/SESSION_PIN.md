# Session PIN

FlipPass supports an optional **6–12 digit session PIN** stored with an individual KDBX database.

## What the PIN unlocks

After a database is unlocked with its master password, FlipPass offers to set a session PIN if that database does not already have one. The PIN is confirmed and saved immediately into the currently open KDBX database.

When the existing inactivity lock activates, either the session PIN or the database master password is accepted. The existing configurable failed-attempt limit still applies; reaching the limit closes the database session.

## Storage and restart behavior

- FlipPass does **not** store the PIN itself.
- It stores a versioned, salted PIN verifier under the KDBX Meta/CustomData element, inside the normal encrypted database payload.
- FlipPass loads that verifier only after the KDBX database has been successfully opened with its master password.
- The PIN is therefore remembered by that database across app restarts. It does not need to be enrolled every time.
- The PIN verifier is not written to flippass.conf, a separate SD-card file, or another database.
- A database without a saved PIN continues to use the master password at its inactivity lock. Press Back during the setup prompt to skip enrollment.

The session PIN is a convenience gate for an already unlocked database, not a replacement for a strong master password. Anyone who can unlock the KDBX with its master password can also access the stored verifier. Keep the master password private and protect the physical device.
