#ifndef __LENSD__DISPLAY_H__
#define __LENSD__DISPLAY_H__

#include <elk/list.h>
#include <paint/matte.h>

struct display;

int display_init(void);
int display_deinit(void);

int add_display(const char *path);
int add_all_displays(const char *dir_path);

int display_flush_all(void);
int display_clear_all(void);
int
display_blit_relative(
        struct paint_matte *matte,
        double x,
        double y,
        double width,
        double height);

int displays_lock(void);
int displays_unlock(void);
struct display *display_get_primary(void);

#endif
