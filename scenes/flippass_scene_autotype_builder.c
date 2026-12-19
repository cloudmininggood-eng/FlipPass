#include "flippass_scene_autotype_builder.h"

#include "../flippass.h"
#include "../flippass_autotype_builder.h"
#include "flippass_scene.h"
#include "flippass_scene_status.h"

#include <stdio.h>
#include <string.h>

enum {
    FlipPassAutotypeBuilderItemUsername = 0U,
    FlipPassAutotypeBuilderItemPassword,
    FlipPassAutotypeBuilderItemUrl,
    FlipPassAutotypeBuilderItemTitle,
    FlipPassAutotypeBuilderItemNotes,
    FlipPassAutotypeBuilderItemTab,
    FlipPassAutotypeBuilderItemEnter,
    FlipPassAutotypeBuilderItemPause,
    FlipPassAutotypeBuilderItemUndo,
    FlipPassAutotypeBuilderItemClear,
    FlipPassAutotypeBuilderItemDone,
    FlipPassAutotypeBuilderItemCount,
};

static const char* const flippass_autotype_builder_labels[] = {
    "Add Username",
    "Add Password",
    "Add URL",
    "Add Title",
    "Add Notes",
    "Add Tab",
    "Add Enter",
    "Pause 1 second",
    "Undo Last",
    "Clear Sequence",
    "Done",
};

static const char* const flippass_autotype_builder_tokens[] = {
    "{USERNAME}",
    "{PASSWORD}",
    "{URL}",
    "{TITLE}",
    "{NOTES}",
    "{TAB}",
    "{ENTER}",
    "{DELAY 1000}",
};

static void flippass_autotype_builder_select_callback(void* context, uint32_t index) {
    App* app = context;
    view_dispatcher_send_custom_event(app->view_dispatcher, index + 1U);
}

static void flippass_autotype_builder_update_header(App* app) {
    size_t token_count = 0U;
    const char* sequence = app->editor_entry_autotype;
    for(size_t index = 0U; sequence[index] != '\0'; index++) {
        if(sequence[index] == '{') {
            token_count++;
        }
    }

    if(token_count == 0U) {
        snprintf(app->autotype_builder_header, sizeof(app->autotype_builder_header), "%s", "AutoType Builder");
    } else {
        snprintf(
            app->autotype_builder_header,
            sizeof(app->autotype_builder_header),
            "AutoType Builder (%lu steps)",
            (unsigned long)token_count);
    }
}

static void flippass_autotype_builder_build_menu(App* app) {
    submenu_reset(app->submenu);
    flippass_autotype_builder_update_header(app);
    submenu_set_header(app->submenu, app->autotype_builder_header);

    for(uint32_t index = 0U; index < FlipPassAutotypeBuilderItemCount; index++) {
        submenu_add_item(
            app->submenu,
            flippass_autotype_builder_labels[index],
            index,
            flippass_autotype_builder_select_callback,
            app);
    }

    if(app->autotype_builder_selected_index >= FlipPassAutotypeBuilderItemCount) {
        app->autotype_builder_selected_index = FlipPassAutotypeBuilderItemUsername;
    }
    submenu_set_selected_item(app->submenu, app->autotype_builder_selected_index);
}

static void flippass_autotype_builder_show_full(App* app) {
    flippass_scene_status_show(
        app,
        "Sequence Full",
        "AutoType sequence is full. Undo or clear an item before adding more.",
        FlipPassScene_AutotypeBuilder);
    scene_manager_next_scene(app->scene_manager, FlipPassScene_Status);
}

static void flippass_autotype_builder_finish(App* app) {
    if(!scene_manager_search_and_switch_to_previous_scene(
           app->scene_manager, FlipPassScene_Editor)) {
        scene_manager_previous_scene(app->scene_manager);
    }
}

void flippass_scene_autotype_builder_on_enter(void* context) {
    App* app = context;

    flippass_ui_ensure_submenu(app);
    flippass_autotype_builder_build_menu(app);
    view_dispatcher_switch_to_view(app->view_dispatcher, AppViewSubmenu);
}

bool flippass_scene_autotype_builder_on_event(void* context, SceneManagerEvent event) {
    App* app = context;

    if(event.type == SceneManagerEventTypeBack) {
        flippass_autotype_builder_finish(app);
        return true;
    }

    if(event.type != SceneManagerEventTypeCustom || event.event == 0U ||
       event.event > FlipPassAutotypeBuilderItemCount) {
        return false;
    }

    const uint32_t selected = event.event - 1U;
    app->autotype_builder_selected_index = selected;

    if(selected < COUNT_OF(flippass_autotype_builder_tokens)) {
        if(!flippass_autotype_builder_append(
               app->editor_entry_autotype,
               sizeof(app->editor_entry_autotype),
               flippass_autotype_builder_tokens[selected])) {
            flippass_autotype_builder_show_full(app);
            return true;
        }
    } else if(selected == FlipPassAutotypeBuilderItemUndo) {
        (void)flippass_autotype_builder_undo(
            app->editor_entry_autotype, sizeof(app->editor_entry_autotype));
    } else if(selected == FlipPassAutotypeBuilderItemClear) {
        app->editor_entry_autotype[0] = '\0';
    } else if(selected == FlipPassAutotypeBuilderItemDone) {
        flippass_autotype_builder_finish(app);
        return true;
    }

    flippass_autotype_builder_build_menu(app);
    return true;
}

void flippass_scene_autotype_builder_on_exit(void* context) {
    App* app = context;
    if(app->submenu != NULL) {
        submenu_reset(app->submenu);
    }
}
