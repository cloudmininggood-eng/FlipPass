/**
 * @file flippass_scene_session_pin.c
 * @brief Enroll a short RAM-only PIN for the currently unlocked database session.
 */
#include "flippass_scene_session_pin.h"

#include "../flippass.h"
#include "../kdbx/memzero.h"
#include "../mntminput/text_input.h"
#include "flippass_scene.h"
#include "flippass_scene_status.h"

#include <stdio.h>
#include <string.h>

typedef enum {
    FlipPassSessionPinStateSet = 0,
    FlipPassSessionPinStateConfirm,
} FlipPassSessionPinState;

static bool flippass_session_pin_validator(
    const char* text,
    FuriString* error,
    void* context) {
    UNUSED(context);

    const size_t length = text != NULL ? strlen(text) : 0U;
    if(length < FLIPPASS_SESSION_PIN_MIN_LENGTH ||
       length > FLIPPASS_SESSION_PIN_MAX_LENGTH) {
        if(error != NULL) {
            furi_string_set_str(error, "Use 6 to 12 digits.");
        }
        return false;
    }

    for(size_t index = 0U; index < length; index++) {
        if(text[index] < '0' || text[index] > '9') {
            if(error != NULL) {
                furi_string_set_str(error, "PIN must contain digits only.");
            }
            return false;
        }
    }

    return true;
}

static void flippass_session_pin_first_callback(void* context);
static void flippass_session_pin_confirm_callback(void* context);

static void flippass_session_pin_configure_input(
    App* app,
    const char* header,
    TextInputCallback callback) {
    furi_assert(app);
    furi_assert(app->text_input);

    text_input_set_header_text(app->text_input, header);
    text_input_set_result_callback(
        app->text_input,
        callback,
        app,
        app->text_buffer,
        sizeof(app->text_buffer),
        true);
    text_input_set_minimum_length(app->text_input, FLIPPASS_SESSION_PIN_MIN_LENGTH);
    text_input_set_validator(app->text_input, flippass_session_pin_validator, app);
    text_input_set_is_password(app->text_input, true);
    text_input_set_for_open(app->text_input, true);
    view_dispatcher_switch_to_view(app->view_dispatcher, AppViewPasswordEntry);
}

static void flippass_session_pin_first_callback(void* context) {
    App* app = context;
    furi_assert(app);

    if(!flippass_session_pin_validator(app->text_buffer, NULL, app)) {
        flippass_clear_text_buffer(app);
        return;
    }

    memcpy(
        app->session_pin_pending, app->text_buffer, strlen(app->text_buffer) + 1U);
    flippass_clear_text_buffer(app);
    scene_manager_set_scene_state(
        app->scene_manager, FlipPassScene_SessionPin, FlipPassSessionPinStateConfirm);
    flippass_session_pin_configure_input(
        app, "Confirm Session PIN", flippass_session_pin_confirm_callback);
}

static void flippass_session_pin_finish(App* app, bool success) {
    furi_assert(app);

    memzero(app->session_pin_pending, sizeof(app->session_pin_pending));
    flippass_clear_text_buffer(app);
    app->session_pin_prompt_skipped = !success;

    if(!scene_manager_previous_scene(app->scene_manager)) {
        flippass_request_exit(app);
        return;
    }

    if(success) {
        flippass_scene_status_show(
            app,
            "Session PIN Saved",
            "PIN is saved in this encrypted database. The master password is still needed after restart.",
            FlipPassScene_DbEntries);
        scene_manager_next_scene(app->scene_manager, FlipPassScene_Status);
    }
}

static void flippass_session_pin_confirm_callback(void* context) {
    App* app = context;
    furi_assert(app);

    if(!flippass_session_pin_validator(app->text_buffer, NULL, app) ||
       strcmp(app->session_pin_pending, app->text_buffer) != 0) {
        memzero(app->session_pin_pending, sizeof(app->session_pin_pending));
        flippass_clear_text_buffer(app);
        scene_manager_set_scene_state(
            app->scene_manager, FlipPassScene_SessionPin, FlipPassSessionPinStateSet);
        flippass_session_pin_configure_input(
            app, "PIN mismatch - try again", flippass_session_pin_first_callback);
        return;
    }

    const bool was_dirty = app->database_dirty;
    const bool stored = flippass_session_store_pin(app, app->session_pin_pending);
    FuriString* error = furi_string_alloc();
    bool saved = false;

    if(stored) {
        if(app->file_path != NULL && !furi_string_empty(app->file_path)) {
            saved = flippass_save_current_database(
                app, furi_string_get_cstr(app->file_path), NULL, error);
        } else {
            furi_string_set_str(error, "The current database path is unavailable.");
        }
    }

    if(!saved && stored) {
        flippass_session_load_pin_metadata(app, NULL, 0U);
        app->database_dirty = was_dirty;
    }

    flippass_session_pin_finish(app, saved);
    if(!saved) {
        const char* detail = !furi_string_empty(error) ?
                                 furi_string_get_cstr(error) :
                                 "The PIN could not be saved. The database master password still works.";
        flippass_scene_status_show(
            app, "PIN Save Failed", detail, FlipPassScene_DbEntries);
        scene_manager_next_scene(app->scene_manager, FlipPassScene_Status);
    }
    furi_string_free(error);
}

void flippass_scene_session_pin_on_enter(void* context) {
    App* app = context;
    furi_assert(app);

    flippass_ui_ensure_text_input(app);
    memzero(app->session_pin_pending, sizeof(app->session_pin_pending));
    flippass_clear_text_buffer(app);
    scene_manager_set_scene_state(
        app->scene_manager, FlipPassScene_SessionPin, FlipPassSessionPinStateSet);

    flippass_session_pin_configure_input(
        app, "Set Session PIN (6-12 digits)", flippass_session_pin_first_callback);
}

bool flippass_scene_session_pin_on_event(void* context, SceneManagerEvent event) {
    App* app = context;

    if(event.type == SceneManagerEventTypeBack) {
        flippass_session_pin_finish(app, false);
        return true;
    }

    return false;
}

void flippass_scene_session_pin_on_exit(void* context) {
    App* app = context;

    if(app->text_input != NULL) {
        text_input_set_validator(app->text_input, NULL, NULL);
        text_input_set_minimum_length(app->text_input, 0U);
        text_input_set_is_password(app->text_input, false);
        text_input_set_for_open(app->text_input, false);
        text_input_reset(app->text_input);
    }

    memzero(app->session_pin_pending, sizeof(app->session_pin_pending));
    flippass_clear_text_buffer(app);
}
