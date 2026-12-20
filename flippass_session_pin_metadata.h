#pragma once

/*
 * KDBX Meta/CustomData item used for the optional FlipPass session PIN.
 * Its value is part of the encrypted KDBX payload; it is not app-global data.
 */
#define FLIPPASS_SESSION_PIN_METADATA_KEY     "FlipPass.SessionPin.v1"
#define FLIPPASS_SESSION_PIN_METADATA_VERSION "01"
#define FLIPPASS_SESSION_PIN_METADATA_SIZE    99U /* 98 hex chars + NUL */
#define FLIPPASS_SESSION_PIN_MIN_LENGTH       6U
#define FLIPPASS_SESSION_PIN_MAX_LENGTH       12U
#define FLIPPASS_SESSION_PIN_SIZE             (FLIPPASS_SESSION_PIN_MAX_LENGTH + 1U)
#define FLIPPASS_SESSION_PIN_SALT_SIZE        16U
#define FLIPPASS_SESSION_PIN_DIGEST_SIZE      32U
