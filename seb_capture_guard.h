#ifndef SEB_CAPTURE_GUARD_H
#define SEB_CAPTURE_GUARD_H

#include <stdbool.h>

struct cg_server;

/* Offers ext_output_image_capture_source_manager_v1 with SEB's windows
 * excluded from capture unless the exam allows window capture. */
bool seb_capture_guard_create(struct cg_server *server);
/* Removes a window-capture marker left by an earlier session (call once
 * WAYLAND_DISPLAY is set). */
void seb_capture_guard_reset(void);

#endif
