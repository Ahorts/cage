/*
 * seb-kiosk: screen-capture guard, matching the Windows Safe Exam Browser.
 *
 * Windows SEB marks all of its windows WDA_EXCLUDEFROMCAPTURE unless the exam
 * allows window capture ("allowScreenSharing") or uses SEB's own screen
 * proctoring. A page that shares the entire screen (getDisplayMedia) then gets
 * a monitor capture in which SEB is missing: only the empty desktop behind it.
 *
 * In the kiosk every window is SEB's, so the guarded capture is the empty
 * desktop: a black screen of the output's size. The guard is on by default.
 * SEB turns it off for an exam that allows window capture by creating
 *   $XDG_RUNTIME_DIR/seb-kiosk-$WAYLAND_DISPLAY.allow-window-capture
 * (a marker can only make capture show more, never less).
 *
 * This replaces wlroots' ext_output_image_capture_source_manager_v1, which is
 * only offered to the root-installed screen-sharing portal (seb_kiosk.c).
 */
#define _POSIX_C_SOURCE 200809L

#include "seb_capture_guard.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wayland-server-core.h>
#include <wlr/interfaces/wlr_ext_image_capture_source_v1.h>
#include <wlr/types/wlr_ext_image_capture_source_v1.h>
#include <wlr/types/wlr_output.h>
#include <wlr/types/wlr_scene.h>
#include <wlr/util/log.h>

#include "ext-image-capture-source-v1-protocol.h"
#include "server.h"

#define GUARD_MANAGER_VERSION 1

struct capture_guard {
	struct cg_server *server;
	struct wl_global *global;
	struct wlr_scene *empty_scene;
	struct wlr_scene_rect *empty_desktop;
	struct wlr_ext_image_capture_source_v1 *screen_source;
	struct wlr_ext_image_capture_source_v1 *empty_source;
	/* Capture only yields frames when the image changes; Chromium mutes a track
	 * that gets none for a while (and exam pages then report the screen share as
	 * lost). The keep-alive changes the captured image invisibly a few times a
	 * second: the empty desktop alternates between #000000 and #000001, and a
	 * single top-left pixel above the exam does the same for the real screen. */
	struct wlr_scene_rect *screen_pixel;
	struct wl_event_source *keep_alive;
	bool phase;
};

#define KEEP_ALIVE_MS 200

static void
marker_path(char *path, size_t size)
{
	const char *runtime = getenv("XDG_RUNTIME_DIR");
	const char *display = getenv("WAYLAND_DISPLAY");
	if (!runtime || !display || strchr(display, '/')) {
		path[0] = '\0';
		return;
	}
	snprintf(path, size, "%s/seb-kiosk-%s.allow-window-capture", runtime, display);
}

static int
handle_keep_alive(void *data)
{
	struct capture_guard *guard = data;
	guard->phase = !guard->phase;
	const float level = guard->phase ? 1.0f / 255.0f : 0.0f;
	const float color[4] = {0.0f, 0.0f, level, 1.0f};
	wlr_scene_rect_set_color(guard->empty_desktop, color);
	if (guard->screen_pixel) {
		/* Nearly transparent (premultiplied black at 1/255 or 2/255 alpha): it
		 * changes the exam's corner pixel by at most one level, invisibly. */
		const float alpha = guard->phase ? 2.0f / 255.0f : 1.0f / 255.0f;
		const float overlay[4] = {0.0f, 0.0f, 0.0f, alpha};
		wlr_scene_node_raise_to_top(&guard->screen_pixel->node);
		wlr_scene_rect_set_color(guard->screen_pixel, overlay);
	}
	wl_event_source_timer_update(guard->keep_alive, KEEP_ALIVE_MS);
	return 0;
}

static void
start_keep_alive(struct capture_guard *guard)
{
	if (guard->keep_alive) {
		return;
	}
	struct wl_event_loop *loop = wl_display_get_event_loop(guard->server->wl_display);
	guard->keep_alive = wl_event_loop_add_timer(loop, handle_keep_alive, guard);
	if (guard->keep_alive) {
		wl_event_source_timer_update(guard->keep_alive, KEEP_ALIVE_MS);
	}
}

static bool
window_capture_allowed(void)
{
	char path[512];
	marker_path(path, sizeof(path));
	return path[0] && access(path, F_OK) == 0;
}

void
seb_capture_guard_reset(void)
{
	/* A marker left by an earlier session must not relax this one. */
	char path[512];
	marker_path(path, sizeof(path));
	if (path[0]) {
		unlink(path);
	}
}

static void
manager_handle_create_source(struct wl_client *client, struct wl_resource *manager_resource, uint32_t new_id,
			     struct wl_resource *output_resource)
{
	struct capture_guard *guard = wl_resource_get_user_data(manager_resource);
	struct wlr_output *output = wlr_output_from_resource(output_resource);
	struct cg_server *server = guard->server;
	struct wl_event_loop *loop = wl_display_get_event_loop(server->wl_display);

	struct wlr_ext_image_capture_source_v1 *source;
	if (window_capture_allowed()) {
		if (!guard->screen_source) {
			guard->screen_source = wlr_ext_image_capture_source_v1_create_with_scene_node(
				&server->scene->tree.node, loop, server->allocator, server->renderer);
		}
		if (!guard->screen_pixel) {
			const float faint[4] = {0.0f, 0.0f, 0.0f, 1.0f / 255.0f};
			guard->screen_pixel = wlr_scene_rect_create(&server->scene->tree, 1, 1, faint);
		}
		source = guard->screen_source;
		wlr_log(WLR_INFO, "seb-kiosk: screen capture shows the exam (window capture allowed)");
	} else {
		if (output) {
			wlr_scene_rect_set_size(guard->empty_desktop, output->width, output->height);
		}
		if (!guard->empty_source) {
			guard->empty_source = wlr_ext_image_capture_source_v1_create_with_scene_node(
				&guard->empty_scene->tree.node, loop, server->allocator, server->renderer);
		}
		source = guard->empty_source;
		wlr_log(WLR_INFO, "seb-kiosk: screen capture shows the empty desktop (SEB excluded from capture)");
	}
	start_keep_alive(guard);
	if (!source || !wlr_ext_image_capture_source_v1_create_resource(source, client, new_id)) {
		wl_client_post_no_memory(client);
	}
}

static void
manager_handle_destroy(struct wl_client *client, struct wl_resource *resource)
{
	wl_resource_destroy(resource);
}

static const struct ext_output_image_capture_source_manager_v1_interface manager_impl = {
	.create_source = manager_handle_create_source,
	.destroy = manager_handle_destroy,
};

static void
manager_bind(struct wl_client *client, void *data, uint32_t version, uint32_t id)
{
	struct wl_resource *resource =
		wl_resource_create(client, &ext_output_image_capture_source_manager_v1_interface, version, id);
	if (!resource) {
		wl_client_post_no_memory(client);
		return;
	}
	wl_resource_set_implementation(resource, &manager_impl, data, NULL);
}

bool
seb_capture_guard_create(struct cg_server *server)
{
	struct capture_guard *guard = calloc(1, sizeof(*guard));
	if (!guard) {
		return false;
	}
	guard->server = server;
	guard->empty_scene = wlr_scene_create();
	const float black[4] = {0.0f, 0.0f, 0.0f, 1.0f};
	guard->empty_desktop = guard->empty_scene
				       ? wlr_scene_rect_create(&guard->empty_scene->tree, 1280, 720, black)
				       : NULL;
	guard->global = wl_global_create(server->wl_display, &ext_output_image_capture_source_manager_v1_interface,
					 GUARD_MANAGER_VERSION, guard, manager_bind);
	if (!guard->empty_desktop || !guard->global) {
		wlr_log(WLR_ERROR, "seb-kiosk: unable to create the screen-capture guard");
		return false;
	}
	return true;
}
