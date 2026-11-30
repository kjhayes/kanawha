#ifndef __LENSD__MOUSE_H__
#define __LENSD__MOUSE_H__

#include <kanawha/input.h>

int mouse_init(void);
int mouse_deinit(void);

double mouse_x_pos(void);
double mouse_y_pos(void);
double mouse_width(void);
double mouse_height(void);

struct paint_matte *
mouse_matte(void);

int
mouse_handle_event(
        struct input_event *evt);

#endif
