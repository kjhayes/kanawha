
#include "mouse.h"
#include <paint/image.h>

static double _mouse_x = 0.5;
static double _mouse_y = 0.5;
static double _mouse_width = 0.02;
static double _mouse_height = 0.03;
static double _mouse_x_sens = 0.001;
static double _mouse_y_sens = -0.001;

static struct paint_matte *_mouse_matte = NULL;

static struct gfx_layout default_mouse_layout = {
    .order = GFX_ORDER_ROW_MAJOR,
    .width  = 12,
    .height = 12,
    .offset = 0,
    .stride = 4,
    .linestride = 4 * 12,
    .format = GFX_FORMAT_RGBA32,
};

#define W 0xFFFFFFFFU
#define B 0xFF000000U
#define A 0x00000000U
static uint32_t
default_mouse_data[12*12] = {
    B,B,B,B,B,B,B,B,B,B,A,A, 
    B,B,W,W,W,W,W,W,W,W,B,B,
    B,W,W,W,W,W,W,W,W,W,W,B,
    B,W,W,W,W,W,W,B,B,B,B,A,
    B,W,W,W,W,W,B,A,A,A,A,A,
    B,W,W,W,W,W,W,B,A,A,A,A,
    B,W,W,W,B,W,W,W,B,A,A,A,
    B,W,W,B,A,B,W,W,W,B,A,A,
    B,W,W,B,A,A,B,W,W,W,B,A,
    B,W,W,B,A,A,A,B,W,W,W,B,
    A,B,W,B,A,A,A,A,B,W,B,B,
    A,B,B,A,A,A,A,A,A,B,B,A,
};
#undef W
#undef B
#undef A

static inline int
mouse_matte_init(void) {
    int res;

    if(_mouse_matte != NULL) {
        return -EALREADY;
    }

    struct paint_matte *matte;
    matte = paint_matte_create(
            &default_mouse_data,
            sizeof(default_mouse_data));
    if(matte == NULL) {
        return -ENOMEM;
    }
    res = paint_matte_add_layer(
            matte,
            &default_mouse_layout);
    if(res) {
        paint_matte_destroy(matte);
        return res;
    }

    _mouse_matte = matte;
    return 0;
}
static inline int
mouse_matte_deinit(void) {
    if(_mouse_matte == NULL) {
        return -EINVAL;
    }
    paint_matte_destroy(_mouse_matte);
    _mouse_matte = NULL;
    return 0;
}

int mouse_init(void)
{
    int res;
    _mouse_x = 0.5;
    _mouse_y = 0.5;
    res = mouse_matte_init();
    if(res) {
        return res;
    }
    return 0;
}
int mouse_deinit(void)
{
    int res;
    res = mouse_matte_deinit();
    if(res) {
        return res;
    }
    return 0;
}

double mouse_x_pos(void)
{
    return _mouse_x;
}
double mouse_y_pos(void)
{
    return _mouse_y;
}

double
mouse_width(void)
{
    return _mouse_width;
}
double
mouse_height(void)
{
    return _mouse_height;
}

struct paint_matte *
mouse_matte(void)
{
    return _mouse_matte;
}

int
mouse_handle_event(
        struct input_event *evt)
{
    if(evt->type != INPUT_EVT_MOUSE) {
        return 0;
    }
    int dix = evt->mouse_delta_x;
    int diy = evt->mouse_delta_y;

    double dx = dix * _mouse_x_sens;
    double dy = diy * _mouse_y_sens;

    double x = dx + _mouse_x;
    double y = dy + _mouse_y;
    
    if(x < 0.0) {
        x = 0.0;
    }
    else if(x > 1.0) {
        x = 1.0;
    }
    if(y < 0.0) {
        y = 0.0;
    }
    else if(y > 1.0) {
        y = 1.0;
    }

    _mouse_x = x;
    _mouse_y = y;

    return 0;
}

