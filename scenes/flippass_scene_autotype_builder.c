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

/* The editor already owns a VariableItemList view. Reuse it instead of
 * allocating a second Submenu view while the editor and text-input views are
 * still resident; this keeps the builder usable on the Flipper's small heap. */
static void flippass_autotype_builder_select_callback(void* context, uint32_t index) {
    App* app = context;
    view_dispatcher_send_custom_event(app->view_dispatcher, index + 1U);
}

static void flippass_autotype_builder_build_menu(App* app) {
    variable_item_list_reset(app->variable_item_list);

    for(uint32_t index = 0U; index < FlipPassAutotypeBuilderItemCount; index++) {
        VariableItem* item = variable_item_list_add(
            app->variable_item_list,
            flippass_autotype_builder_labels[index],
            1U,
            NULL,
            app);
        variable_item_set_current_value_text(item, " ");
    }

    variable_item_list_set_enter_callback(
        app->variable_item_list, flippass_autotype_builder_select_callback, app);

    if(app->autotype_builder_selected_index >= FlipPassAutotypeBuilderItemCount) {
        app->autotype_builder_selected_index = FlipPassAutotypeBuilderItemUsername;
    }
    variable_item_list_set_selected_item(
        app->variable_item_list, (uint8_t)app->autotype_builder_selected_index);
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

    /* The builder is reached only from the entry editor; its list is normally
     * already allocated. Keep the ensure call for lifecycle recovery paths. */
    flippass_ui_ensure_variable_item_list(app);
    flippass_autotype_builder_build_menu(app);
    view_dispatcher_switch_to_view(app->view_dispatcher, AppViewVariableItemList);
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
    if(app->variable_item_list != NULL) {
        variable_item_list_reset(app->variable_item_list);
    }
}
