#include "../kdbx/aes.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static bool cbc_encrypt_block(
    const uint8_t input[16],
    uint8_t chain[16],
    uint8_t output[16],
    const aes_encrypt_ctx* aes) {
    uint8_t block[16];
    for(size_t i = 0U; i < sizeof(block); i++) {
        block[i] = input[i] ^ chain[i];
    }
    const bool ok = aes_encrypt(block, output, aes) == EXIT_SUCCESS;
    if(ok) {
        memcpy(chain, output, sizeof(block));
    }
    memset(block, 0, sizeof(block));
    return ok;
}

static bool test_cbc_compensation(uint64_t rounds) {
    static const uint8_t salt[32] = {
        0x91, 0x27, 0x44, 0xAC, 0x06, 0x51, 0xE3, 0x78,
        0xBD, 0x2A, 0x90, 0x16, 0x63, 0xF4, 0x0D, 0xA8,
        0x3C, 0x7E, 0x19, 0xD2, 0x55, 0xB0, 0x8F, 0x21,
        0xE6, 0x4B, 0x73, 0x0A, 0xC9, 0x35, 0x62, 0xFD,
    };
    static const uint8_t seed[32] = {
        0x2D, 0x73, 0xC1, 0x08, 0x9A, 0xEF, 0x44, 0xB6,
        0x10, 0x5C, 0xD8, 0x37, 0xA2, 0x69, 0xF0, 0x4E,
        0x88, 0x14, 0xBE, 0x53, 0x07, 0xCA, 0x61, 0x9D,
        0xF2, 0x3B, 0x75, 0xE0, 0x46, 0xA9, 0x12, 0xCD,
    };

    aes_encrypt_ctx aes;
    uint8_t reference[32];
    uint8_t emulated[32];
    uint8_t cbc_chain[16] = {0U};

    if(aes_encrypt_key256(salt, &aes) != EXIT_SUCCESS) {
        return false;
    }
    memcpy(reference, seed, sizeof(reference));
    memcpy(emulated, seed, sizeof(emulated));

    for(uint64_t round = 0U; round < rounds; round++) {
        uint8_t expected[32];
        uint8_t input[16];
        uint8_t next[32];

        memcpy(expected, reference, sizeof(expected));
        if(aes_encrypt(expected, expected, &aes) != EXIT_SUCCESS ||
           aes_encrypt(expected + 16U, expected + 16U, &aes) != EXIT_SUCCESS) {
            return false;
        }

        for(size_t i = 0U; i < sizeof(input); i++) {
            input[i] = emulated[i];
            if(round != 0U) {
                input[i] ^= emulated[i + 16U];
            }
        }
        if(!cbc_encrypt_block(input, cbc_chain, next, &aes)) {
            return false;
        }

        for(size_t i = 0U; i < sizeof(input); i++) {
            input[i] = emulated[i + 16U] ^ next[i];
        }
        if(!cbc_encrypt_block(input, cbc_chain, next + 16U, &aes)) {
            return false;
        }

        memcpy(reference, expected, sizeof(reference));
        memcpy(emulated, next, sizeof(emulated));
        if(memcmp(reference, emulated, sizeof(reference)) != 0) {
            fprintf(stderr, "CBC compensation mismatch at round %llu\n",
                    (unsigned long long)(round + 1U));
            return false;
        }
    }

    memset(&aes, 0, sizeof(aes));
    memset(reference, 0, sizeof(reference));
    memset(emulated, 0, sizeof(emulated));
    memset(cbc_chain, 0, sizeof(cbc_chain));
    return true;
}

int main(void) {
    static const uint64_t rounds[] = {1U, 2U, 3U, 17U, 255U, 200000U};
    for(size_t i = 0U; i < sizeof(rounds) / sizeof(rounds[0]); i++) {
        if(!test_cbc_compensation(rounds[i])) {
            fprintf(stderr, "AES-KDF CBC compensation test failed (%llu rounds)\n",
                    (unsigned long long)rounds[i]);
            return 1;
        }
    }

    puts("AES-KDF CBC compensation equivalence: PASS");
    return 0;
}
