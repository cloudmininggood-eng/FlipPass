# Hardware-accelerated AES-KDF

## Global setting

Hardware acceleration is controlled from **File Explorer > Menu > Config > Hardware AES**. This is a device-wide FlipPass preference stored in `apps_data/flippass/flippass.conf`, not in any `.kdbx` database, and it applies to every database opened by the app. It defaults to **On** to preserve the current accelerated behavior. Set it to **No** to skip the AES peripheral and its parity probe and run the unchanged software AES-KDF implementation. The choice only affects unlocks that actually perform AES-KDF; a valid cached transformed key can skip KDF derivation entirely.

FlipPass uses the STM32WB55 AES peripheral through Flipper's public
`furi_hal_crypto_load_key()`, `furi_hal_crypto_encrypt()`, and
`furi_hal_crypto_unload_key()` APIs when opening a database that uses the
KeePass AES-KDF.

## Why CBC can implement the AES-KDF block operations

KeePass AES-KDF encrypts two independent 16-byte halves of its 32-byte state
with AES-256 under the 32-byte KDF salt on every round. Flipper's public HAL
currently exposes raw-key encryption as CBC, not ECB.

For a CBC chain whose IV is initially zero, its first two outputs are:

- `C0 = AES(state0)`
- `C1 = AES(state1 XOR C0)`

The inputs can be compensated so the outputs match two independent ECB
operations. For the first KDF round, FlipPass submits `state0`, then
`state1 XOR C0`. For each later round, the CBC chain holds the previous
round's second state block, so it submits `state0 XOR previous_state1`, then
`state1 XOR C0`. The two resulting blocks are the exact AES-KDF next state.

The implementation performs one 16-byte HAL encryption call per half-state
block. The HAL lock is acquired once for the KDF and released on every exit
path. Because Flipper's legacy and newer AES HAL paths use different word
representations, FlipPass probes both raw and word-swapped key/data conventions
against the existing software AES implementation. Only a convention that
matches the first one or two complete KDF rounds is selected.

## Runtime safety gate and fallback

Before the hardware result is accepted, FlipPass computes the first one or two
KDF rounds with its existing software AES-256 implementation and compares them
with the CBC-compensated hardware result. This checks the HAL byte order and CBC
chaining behavior both within a round and across a round boundary on the actual
firmware / device.

If key loading, block encryption, or the parity check fails, FlipPass restarts
from the original composite key and performs the complete KDF with the existing
software implementation. The firmware log reports whether hardware passed the
parity check, which word convention was selected, or whether software fallback
was selected. Cancellation and error
exits unload the AES engine and clear temporary key material.

A host regression test also compares the CBC-compensated recurrence with
independent software AES block encryption across several round counts,
including 200,000 rounds. Firmware CI verifies the app builds and imports the
public HAL symbols.

## Performance measurement

The AES peripheral's published block latency is only a theoretical lower
bound. Furi HAL calls, input conversion, polling, and the surrounding database
open pipeline add overhead. No claim about end-to-end unlock time should be
made until the new FAP is timed on a physical Flipper Zero. Compare repeated
opens of the same database and KDF round count, using the same firmware and
battery conditions; record both the KDF duration and total open duration.
