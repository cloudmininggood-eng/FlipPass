#pragma once

#include <stdbool.h>
#include <gui/scene_manager.h>

void flippass_scene_autotype_builder_on_enter(void* context);
bool flippass_scene_autotype_builder_on_event(void* context, SceneManagerEvent event);
void flippass_scene_autotype_builder_on_exit(void* context);
