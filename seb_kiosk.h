#ifndef CG_SEB_KIOSK_H
#define CG_SEB_KIOSK_H

#include <stdbool.h>
#include <sys/types.h>
#include <unistd.h>

struct wl_display;
struct wlr_input_device;

bool seb_kiosk_prepare_environment(void);
void seb_kiosk_install_filter(struct wl_display *display);
void seb_kiosk_set_primary_pid(pid_t pid);
bool seb_kiosk_input_allowed(struct wlr_input_device *device);

#endif
