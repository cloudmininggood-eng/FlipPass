#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/* Windows virtual-key keypad order is 0..9, while USB HID usage order is
 * keypad 1..9 followed by keypad 0. Keep this conversion explicit. */
static inline bool
    flippass_output_keypad_vkey_to_hid(uint32_t vkey, uint16_t* hid_key) {
    static const uint16_t keymap[10] = {
        HID_KEYPAD_0,
        HID_KEYPAD_1,
        HID_KEYPAD_2,
        HID_KEYPAD_3,
        HID_KEYPAD_4,
        HID_KEYPAD_5,
        HID_KEYPAD_6,
        HID_KEYPAD_7,
        HID_KEYPAD_8,
        HID_KEYPAD_9,
    };

    if(hid_key == NULL || vkey < 0x60U || vkey > 0x69U) {
        return false;
    }

    *hid_key = keymap[vkey - 0x60U];
    return true;
}
