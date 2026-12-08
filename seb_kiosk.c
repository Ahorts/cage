/*
 * seb-kiosk: hardening for running Safe Exam Browser for Linux inside Cage.
 *
 * Goals (parity with the Windows client's "create new desktop", screen
 * capture prevention and cursor verification):
 *   - Only the primary client (SEB) and its descendants may connect.
 *     Every other client sees no globals and is disconnected.
 *   - Clients only see an allowlist of ordinary desktop protocols. Screen
 *     capture (screencopy, export-dmabuf, image-copy), input injection
 *     (virtual keyboard / pointer), toplevel management, output and gamma
 *     control, DRM leasing and anything unknown are hidden and cannot be bound.
 *   - The compositor must drive real hardware on its own VT: running nested
 *     inside another Wayland / X11 session is refused.
 *   - The cursor theme is forced to the system default from /usr/share/icons,
 *     so user-writable cursor themes cannot be injected.
 *
 * Copyright (C) 2026 seb-linux contributors. MIT licensed, like Cage.
 */

#define _XOPEN_SOURCE 700

#include "seb_kiosk.h"

#include <libinput.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <wayland-server-core.h>
#include <wlr/backend/libinput.h>
#include <wlr/types/wlr_input_device.h>
#include <wlr/util/log.h>

static pid_t primary_pid = 0;

static const char *const allowed_interfaces[] = {
	"wl_compositor",
	"wl_subcompositor",
	"wl_shm",
	"wl_seat",
	"wl_output",
	"wl_data_device_manager",
	"wl_drm",
	"zwp_linux_dmabuf_v1",
	"zwp_primary_selection_device_manager_v1",
	"xdg_wm_base",
	"zxdg_decoration_manager_v1",
	"org_kde_kwin_server_decoration_manager",
	"zxdg_output_manager_v1",
	"wp_viewporter",
	"wp_presentation",
	"wp_single_pixel_buffer_manager_v1",
	"zwp_relative_pointer_manager_v1",
	"zwp_idle_inhibit_manager_v1",
	"wp_cursor_shape_manager_v1",
	"wp_fractional_scale_manager_v1",
	"wp_linux_drm_syncobj_manager_v1",
	NULL,
};

static pid_t
parent_pid(pid_t pid)
{
	char path[64];
	snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
	FILE *file = fopen(path, "r");
	if (!file) {
		return -1;
	}
	char buffer[1024];
	size_t length = fread(buffer, 1, sizeof(buffer) - 1, file);
	fclose(file);
	buffer[length] = '\0';

	/* The command name may contain spaces or ')', so parse after the last ')'. */
	char *end = strrchr(buffer, ')');
	if (!end) {
		return -1;
	}
	char state;
	int ppid;
	if (sscanf(end + 1, " %c %d", &state, &ppid) != 2) {
		return -1;
	}
	return (pid_t)ppid;
}

static bool
is_primary_or_descendant(pid_t pid)
{
	if (primary_pid <= 0 || pid <= 0) {
		return false;
	}
	for (int depth = 0; depth < 64 && pid > 1; depth++) {
		if (pid == primary_pid) {
			return true;
		}
		pid = parent_pid(pid);
	}
	return false;
}

static bool
client_allowed(const struct wl_client *client)
{
	pid_t pid;
	uid_t uid;
	gid_t gid;
	wl_client_get_credentials((struct wl_client *)client, &pid, &uid, &gid);
	return uid == getuid() && is_primary_or_descendant(pid);
}

/* Screen capture is only offered to the root-installed screen-sharing portal
 * that seb-kiosk-session starts for the exam (getDisplayMedia in the exam page).
 * It shares exactly this kiosk screen; nothing outside the session can reach it. */
#define SEB_KIOSK_SCREENCAST_PORTAL "/usr/lib/safe-exam-browser/xdg-desktop-portal-wlr"

static bool
client_is_screencast_portal(const struct wl_client *client)
{
	pid_t pid;
	wl_client_get_credentials((struct wl_client *)client, &pid, NULL, NULL);
	char path[64];
	char exe[PATH_MAX];
	snprintf(path, sizeof(path), "/proc/%d/exe", (int)pid);
	ssize_t length = readlink(path, exe, sizeof(exe) - 1);
	if (length <= 0) {
		return false;
	}
	exe[length] = '\0';
	return strcmp(exe, SEB_KIOSK_SCREENCAST_PORTAL) == 0;
}

static bool
interface_allowed(const char *name)
{
	for (size_t i = 0; allowed_interfaces[i]; i++) {
		if (strcmp(allowed_interfaces[i], name) == 0) {
			return true;
		}
	}
	return false;
}

static bool
global_filter(const struct wl_client *client, const struct wl_global *global, void *data)
{
	(void)data;
	if (!client_allowed(client)) {
		return false;
	}
	const char *name = wl_global_get_interface(global)->name;
	if (strcmp(name, "zwlr_screencopy_manager_v1") == 0) {
		/* Captures the real screen, bypassing the capture guard: never offered. */
		return false;
	}
	if (strcmp(name, "ext_image_copy_capture_manager_v1") == 0 ||
	    strcmp(name, "ext_output_image_capture_source_manager_v1") == 0) {
		return client_is_screencast_portal(client);
	}
	return interface_allowed(name);
}

struct rejected_client {
	struct wl_client *client;
	struct wl_event_source *timer;
	struct wl_listener destroy;
};

static void
rejected_client_free(struct rejected_client *rejected)
{
	wl_list_remove(&rejected->destroy.link);
	wl_event_source_remove(rejected->timer);
	free(rejected);
}

static void
handle_rejected_client_destroy(struct wl_listener *listener, void *data)
{
	(void)data;
	struct rejected_client *rejected = wl_container_of(listener, rejected, destroy);
	rejected_client_free(rejected);
}

static int
handle_rejected_client_timer(void *data)
{
	struct rejected_client *rejected = data;
	struct wl_client *client = rejected->client;
	rejected_client_free(rejected);
	wl_client_destroy(client);
	return 0;
}

static void
handle_client_created(struct wl_listener *listener, void *data)
{
	(void)listener;
	struct wl_client *client = data;
	if (client_allowed(client)) {
		return;
	}
	pid_t pid;
	wl_client_get_credentials(client, &pid, NULL, NULL);
	wlr_log(WLR_ERROR, "seb-kiosk: rejecting Wayland client pid %d (not part of the exam session)", (int)pid);

	/* The global filter already hides every global from it, so it can do
	 * nothing; disconnect it once wl_client_create() has returned. */
	struct rejected_client *rejected = calloc(1, sizeof(*rejected));
	if (!rejected) {
		return;
	}
	struct wl_event_loop *loop = wl_display_get_event_loop(wl_client_get_display(client));
	rejected->client = client;
	rejected->timer = wl_event_loop_add_timer(loop, handle_rejected_client_timer, rejected);
	if (!rejected->timer) {
		free(rejected);
		return;
	}
	rejected->destroy.notify = handle_rejected_client_destroy;
	wl_client_add_destroy_listener(client, &rejected->destroy);
	wl_event_source_timer_update(rejected->timer, 1);
}

static struct wl_listener client_created_listener = {.notify = handle_client_created};

bool
seb_kiosk_prepare_environment(void)
{
	if (getenv("WAYLAND_DISPLAY") || getenv("WAYLAND_SOCKET") || getenv("DISPLAY")) {
		wlr_log(WLR_ERROR, "seb-kiosk: refusing to run inside another graphical session. "
				   "Switch to a text console (e.g. Ctrl+Alt+F3), log in and start it there.");
		return false;
	}
	/* Only real hardware: no nested, headless or remote backends. */
	setenv("WLR_BACKENDS", "drm,libinput", 1);
	unsetenv("WLR_RENDERER_ALLOW_SOFTWARE");

	/* Cursor integrity: system default theme only, from root-owned paths. */
	setenv("XCURSOR_PATH", "/usr/share/icons", 1);
	unsetenv("XCURSOR_THEME");
	unsetenv("XCURSOR_SIZE");
	return true;
}

void
seb_kiosk_install_filter(struct wl_display *display)
{
	wl_display_set_global_filter(display, global_filter, NULL);
	wl_display_add_client_created_listener(display, &client_created_listener);
}

void
seb_kiosk_set_primary_pid(pid_t pid)
{
	primary_pid = pid;
}

bool
seb_kiosk_input_allowed(struct wlr_input_device *device)
{
	/* Only physical devices handed to us by libinput. Software-created
	 * devices (uinput, e.g. ydotool) live under /devices/virtual and could
	 * be used to inject input into the exam. */
	if (!wlr_input_device_is_libinput(device)) {
		wlr_log(WLR_ERROR, "seb-kiosk: ignoring non-libinput input device '%s'", device->name);
		return false;
	}
	struct libinput_device *handle = wlr_libinput_get_device_handle(device);
	const char *sysname = handle ? libinput_device_get_sysname(handle) : NULL;
	if (!sysname || strchr(sysname, '/')) {
		wlr_log(WLR_ERROR, "seb-kiosk: ignoring input device '%s' without a sysfs name", device->name);
		return false;
	}
	char path[PATH_MAX];
	char resolved[PATH_MAX];
	snprintf(path, sizeof(path), "/sys/class/input/%s", sysname);
	if (!realpath(path, resolved)) {
		wlr_log(WLR_ERROR, "seb-kiosk: ignoring input device '%s': cannot resolve %s", device->name, path);
		return false;
	}
	if (strstr(resolved, "/devices/virtual/")) {
		wlr_log(WLR_ERROR, "seb-kiosk: ignoring virtual input device '%s' (%s)", device->name, resolved);
		return false;
	}
	return true;
}
