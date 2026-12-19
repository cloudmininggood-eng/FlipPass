#include <assert.h>
#include <stdint.h>

/* USB HID Usage IDs from the keyboard/keypad page. */
#define HID_KEYPAD_0 0x62U
#define HID_KEYPAD_1 0x59U
#define HID_KEYPAD_2 0x5AU
#define HID_KEYPAD_3 0x5BU
#define HID_KEYPAD_4 0x5CU
#define HID_KEYPAD_5 0x5DU
#define HID_KEYPAD_6 0x5EU
#define HID_KEYPAD_7 0x5FU
#define HID_KEYPAD_8 0x60U
#define HID_KEYPAD_9 0x61U

#include "../plugins/flippass_output_keypad_map.h"

int main(void) {
    static const uint16_t expected[10] = {
        0x62U, 0x59U, 0x5AU, 0x5BU, 0x5CU,
        0x5DU, 0x5EU, 0x5FU, 0x60U, 0x61U,
    };

    for(uint32_t digit = 0U; digit < 10U; digit++) {
        uint16_t hid_key = 0U;
        assert(flippass_output_keypad_vkey_to_hid(0x60U + digit, &hid_key));
        assert(hid_key == expected[digit]);
    }

    {
        uint16_t hid_key = 0U;
        assert(!flippass_output_keypad_vkey_to_hid(0x5FU, &hid_key));
        assert(!flippass_output_keypad_vkey_to_hid(0x6AU, &hid_key));
        assert(!flippass_output_keypad_vkey_to_hid(0x60U, NULL));
    }

    return 0;
}
