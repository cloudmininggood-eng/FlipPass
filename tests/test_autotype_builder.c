#include "../flippass_autotype_builder.h"

#include <assert.h>
#include <string.h>

int main(void) {
    char sequence[64] = "";

    assert(flippass_autotype_builder_append(sequence, sizeof(sequence), "{USERNAME}"));
    assert(flippass_autotype_builder_append(sequence, sizeof(sequence), "{TAB}"));
    assert(flippass_autotype_builder_append(sequence, sizeof(sequence), "{PASSWORD}"));
    assert(strcmp(sequence, "{USERNAME}{TAB}{PASSWORD}") == 0);

    assert(flippass_autotype_builder_undo(sequence, sizeof(sequence)));
    assert(strcmp(sequence, "{USERNAME}{TAB}") == 0);
    assert(flippass_autotype_builder_undo(sequence, sizeof(sequence)));
    assert(strcmp(sequence, "{USERNAME}") == 0);

    char exact_fit[11] = "";
    assert(flippass_autotype_builder_append(exact_fit, sizeof(exact_fit), "{USERNAME}"));
    assert(strcmp(exact_fit, "{USERNAME}") == 0);
    assert(!flippass_autotype_builder_append(exact_fit, sizeof(exact_fit), "{TAB}"));

    char too_small[10] = "";
    assert(!flippass_autotype_builder_append(too_small, sizeof(too_small), "{USERNAME}"));

    char unterminated[] = {'x', 'y'};
    assert(!flippass_autotype_builder_append(unterminated, sizeof(unterminated), "{TAB}"));
    assert(!flippass_autotype_builder_undo(unterminated, sizeof(unterminated)));

    return 0;
}
