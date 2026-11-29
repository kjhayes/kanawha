#ifndef __KANAWHA__LENS_WINDOW_H__
#define __KANAWHA__LENS_WINDOW_H__

#include <kanawha/gfx.h>
#include <kanawha/input.h>
#include <paint/matte.h>

struct lens_window;

struct lens_window *
lens_open_window(void);
int
lens_close_window(
        struct lens_window *window);

struct paint_matte *
lens_window_matte(
        struct lens_window *window);

int
lens_window_get_input(
        struct lens_window *window,
        struct input_event *evt);
int
lens_window_try_get_input(
        struct lens_window *window,
        struct input_event *evt);

#endif
