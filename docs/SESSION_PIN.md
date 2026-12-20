# Session PIN

FlipPass can enroll an optional **6-12 digit session PIN** after a database is unlocked.

## What the PIN unlocks

The PIN unlocks only the currently open, in-memory FlipPass session after its existing inactivity lock activates. At the lock screen, either the session PIN **or the database master password** is accepted. The existing configurable failed-attempt limit still applies; reaching the limit closes the database session.

The PIN is a convenience for re-entering an already authenticated session. It does not replace the KDBX master password and does not change the KDBX file, its key derivation settings, or the global app configuration.

## Storage and restart behavior

- The PIN itself is never written to the SD card or KDBX database.
- FlipPass stores only a keyed HMAC verifier in RAM, using the current ephemeral session key as the HMAC key.
- That ephemeral session key is wrapped by the Flipper hardware unique-key enclave; the PIN verifier is cleared when the database session is cleared.
- Closing FlipPass, restarting the app, or rebooting the Flipper destroys the in-memory verifier and session key. The next launch always requires the database master password.
- PIN setup is offered after a normal successful unlock. Press Back to skip it; the session will continue to use the master password at the inactivity lock.

The PIN has a deliberately short numeric format, so it should not be treated as a replacement for a strong master password. Protect the physical device and keep the master password private.
