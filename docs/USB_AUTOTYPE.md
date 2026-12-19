# USB AutoType and password generation

## Windows 11 USB HID setup

1. Connect the Flipper with a known data-capable USB cable directly to the PC. Charge-only cables cannot enumerate a keyboard.
2. In FlipPass, open **File Browser → Config → Keyboard Layout** and choose the layout that matches Windows. For a US Windows layout, choose `en-US`. Avoid Alt+NumPad unless you specifically need that fallback.
3. Open the target sign-in form first and put the caret in its username field before starting AutoType. FlipPass switches the Flipper's USB interface to HID, waits for host enumeration, and synchronizes neutral reports before typing.
4. Keep the target window focused while the sequence runs. Press Back on the Flipper to cancel.

The USB transport deliberately re-enumerates as a keyboard. Windows may briefly refresh the USB device list during that transition. If no keyboard appears, try another data cable/USB port and confirm the selected keyboard layout. The app reports a generic failure when the device connects but the host or target application rejects the typed sequence; physical Windows 11 testing is still required.

## AutoType sequences

When an entry has no custom AutoType sequence, FlipPass uses:

```text
{USERNAME}{TAB}{PASSWORD}{ENTER}
```

To build a custom sequence on the Flipper, edit an entry's **AutoType** field, leave it empty, and confirm. The **AutoType Builder** opens; select fields and keys in the order they should be typed. For example, choose **Add Username**, **Add Tab**, **Add Password**, then **Add Enter**, and select **Done**. The builder also offers URL, Title, Notes, a 1-second pause, Undo Last, and Clear Sequence. The generated token string is inserted into the entry's AutoType field. You can still type or edit a sequence manually.

Common field placeholders:

- `{USERNAME}`, `{PASSWORD}`, `{URL}`, `{TITLE}`, `{NOTES}`, `{UUID}`
- `{GROUP}`, `{GROUP_PATH}`
- `{DB_PATH}`, `{DB_DIR}`, `{DB_NAME}`, `{DB_BASENAME}`, `{DB_EXT}`
- `{URL:SCM}`, `{URL:HOST}`, `{URL:PORT}`, `{URL:PATH}`, `{URL:QUERY}`, `{URL:USERINFO}`, `{URL:USERNAME}`, `{URL:PASSWORD}`, `{URL:RMVSCM}`

Special-key tokens include `{TAB}`, `{ENTER}`, `{HOME}`, `{END}`, `{UP}`, `{DOWN}`, `{LEFT}`, `{RIGHT}`, `{PGUP}`, `{PGDN}`, `{BACKSPACE}`, and `{DELETE}`. Modifier prefixes use KeePass-style notation: `+` Shift, `^` Ctrl, and `%` Alt, for example `+({TAB})`.

Timing controls:

- `{DELAY 1000}` pauses for 1 second at that point in the sequence.
- `{DELAY=80}` sets the inter-key gap to 80 ms for the rest of the sequence.
- **Config → AutoType Gap** sets the default inter-key gap (20–300 ms). The default remains 45 ms. Use 80–150 ms for a slow host or a laggy remote desktop; use lower values only after confirming that the target receives every character.

The current parser also supports `{CLEARFIELD}` and Windows virtual-key actions such as `{VKEY 13}` / `{VKEY-EX 13}`. Numeric keypad virtual keys are translated explicitly to USB HID keypad usages.

## Password generator

The generator keeps the existing Full, Alnum, Alpha, Symbols, Decimal, Hex, UTF-8, Octal, Binary, and Layout presets. Two new presets are available:

- **Full Safe**: lowercase, uppercase, digits, and symbols while excluding easy-to-confuse `O/o`, `0`, `I/l`, and `1`.
- **Alnum Safe**: lowercase, uppercase, and digits with those same lookalikes excluded.

The generator still uses the Flipper hardware random source and enforces at least one character from each selected class when the password is long enough. Length choices now include 28, 40, 96, and 192 in addition to the previous values; the maximum remains 255 characters.
