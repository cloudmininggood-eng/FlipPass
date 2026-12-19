#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

/* Append one complete AutoType token without ever truncating an existing sequence. */
static inline bool flippass_autotype_builder_append(
    char* sequence,
    size_t capacity,
    const char* token) {
    if(sequence == NULL || token == NULL || capacity == 0U) {
        return false;
    }

    size_t sequence_len = 0U;
    while(sequence_len < capacity && sequence[sequence_len] != '\0') {
        sequence_len++;
    }
    if(sequence_len == capacity) {
        return false;
    }

    const size_t token_len = strlen(token);
    if(token_len == 0U || token_len >= capacity - sequence_len) {
        return false;
    }

    memcpy(sequence + sequence_len, token, token_len + 1U);
    return true;
}

/* Builder entries are complete braced tokens, so undo removes the last whole token. */
static inline bool flippass_autotype_builder_undo(char* sequence, size_t capacity) {
    if(sequence == NULL || capacity == 0U) {
        return false;
    }

    size_t sequence_len = 0U;
    while(sequence_len < capacity && sequence[sequence_len] != '\0') {
        sequence_len++;
    }
    if(sequence_len == 0U || sequence_len == capacity || sequence[sequence_len - 1U] != '}') {
        return false;
    }

    size_t token_start = sequence_len - 1U;
    while(token_start > 0U && sequence[token_start] != '{') {
        token_start--;
    }
    if(sequence[token_start] != '{') {
        return false;
    }

    sequence[token_start] = '\0';
    return true;
}
