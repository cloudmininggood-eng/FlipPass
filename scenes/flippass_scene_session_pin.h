/**
 * @file flippass_scene_session_pin.h
 * @brief Session-only PIN enrollment scene.
 */
#pragma once

#include <gui/scene_manager.h>

void flippass_scene_session_pin_on_enter(void* context);
bool flippass_scene_session_pin_on_event(void* context, SceneManagerEvent event);
void flippass_scene_session_pin_on_exit(void* context);
