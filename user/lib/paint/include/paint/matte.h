#ifndef __PAINT__MATTE_H__
#define __PAINT__MATTE_H__

#include <kanawha/gfx.h>
#include <paint/canvas.h>

struct paint_matte;

#ifndef __always_inline
#define __always_inline __attribute__((always_inline))
#endif

struct paint_matte *
paint_matte_create(
        void *buffer,
        unsigned long buflen);
int
paint_matte_destroy(
        struct paint_matte *);

int
paint_matte_add_layer(
        struct paint_matte *matte,
        struct gfx_layout *layout);

unsigned long
paint_matte_layer_count(
        struct paint_matte *matte);

struct paint_canvas *
paint_matte_get_layer(
        struct paint_matte *matte,
        unsigned long index);

void *
paint_matte_buffer(
        struct paint_matte *matte);
unsigned long
paint_matte_buflen(
        struct paint_matte *matte);

__always_inline
static inline int
paint_matte_blit(
        struct paint_matte *to,
        struct paint_matte *from,
        unsigned long x,
        unsigned long y)
{
    int res;

    unsigned long to_layer_count = paint_matte_layer_count(to);
    unsigned long from_layer_count = paint_matte_layer_count(from);
    unsigned long max_layer_count = to_layer_count > from_layer_count
                                    ? to_layer_count
                                    : from_layer_count;

    for(unsigned long i = 0; i < max_layer_count; i++) {
        unsigned long to_i = i < to_layer_count ? i : to_layer_count - 1;
        unsigned long from_i = i < from_layer_count ? i : from_layer_count - 1;
        struct paint_canvas *to_canvas = paint_matte_get_layer(to, to_i);
        struct paint_canvas *from_canvas = paint_matte_get_layer(from, from_i);
        res = paint_canvas_blit(
                to_canvas,
                from_canvas,
                x,
                y);
        if(res) {
            return res;
        }
    }

    return 0;
}

__always_inline
static inline int
paint_matte_blit_scaled(
        struct paint_matte *to,
        struct paint_matte *from,
        unsigned long x,
        unsigned long y,
        unsigned long width,
        unsigned long height)
{
    int res;

    unsigned long to_layer_count = paint_matte_layer_count(to);
    unsigned long from_layer_count = paint_matte_layer_count(from);
    unsigned long max_layer_count = to_layer_count > from_layer_count
                                    ? to_layer_count
                                    : from_layer_count;

    for(unsigned long i = 0; i < max_layer_count; i++) {
        unsigned long to_i = i < to_layer_count ? i : to_layer_count - 1;
        unsigned long from_i = i < from_layer_count ? i : from_layer_count - 1;
        struct paint_canvas *to_canvas = paint_matte_get_layer(to, to_i);
        struct paint_canvas *from_canvas = paint_matte_get_layer(from, from_i);
        res = paint_canvas_blit_scaled(
                to_canvas,
                from_canvas,
                x,
                y,
                width,
                height);
        if(res) {
            return res;
        }
    }

    return 0;
}

__always_inline
static inline int
paint_matte_blit_relative(
        struct paint_matte *to,
        struct paint_matte *from,
        double rel_x,
        double rel_y,
        double rel_width,
        double rel_height)
{
    int res;

    // Clamp X
    if(rel_x > 1.0) {
        rel_x = 1.0;
    }
    else if(rel_x < 0.0) {
        rel_x = 0.0;
    }
    
    // Clamp Y
    if(rel_y > 1.0) {
        rel_y = 1.0;
    }
    else if(rel_y < 0.0) {
        rel_y = 0.0;
    }

    // Clamp Height
    if(rel_width > 1.0) {
        rel_width = 1.0;
    }
    else if(rel_width < 0.0) {
        rel_width = 0.0;
    }

    // Clamp Height
    if(rel_height > 1.0) {
        rel_height = 1.0;
    }
    else if(rel_height < 0.0) {
        rel_height = 0.0;
    }

    unsigned long to_layer_count = paint_matte_layer_count(to);
    unsigned long from_layer_count = paint_matte_layer_count(from);
    unsigned long max_layer_count = to_layer_count > from_layer_count
                                    ? to_layer_count
                                    : from_layer_count;

    for(unsigned long i = 0; i < max_layer_count; i++) {
        unsigned long to_i = i < to_layer_count ? i : to_layer_count - 1;
        unsigned long from_i = i < from_layer_count ? i : from_layer_count - 1;
        struct paint_canvas *to_canvas = paint_matte_get_layer(to, to_i);
        struct paint_canvas *from_canvas = paint_matte_get_layer(from, from_i);
        struct gfx_layout *layout = paint_canvas_layout(to_canvas);
        unsigned long x = rel_x * layout->width;
        unsigned long y = rel_y * layout->height;
        unsigned long width = rel_width * layout->width;
        unsigned long height = rel_height * layout->height;
        res = paint_canvas_blit_scaled(
                to_canvas,
                from_canvas,
                x,
                y,
                width,
                height);
        if(res) {
            return res;
        }
    }

    return 0;
}

__always_inline
static inline int
paint_matte_blit_full(
        struct paint_matte *to,
        struct paint_matte *from)
{
    int res;

    unsigned long to_layer_count = paint_matte_layer_count(to);
    unsigned long from_layer_count = paint_matte_layer_count(from);
    unsigned long max_layer_count = to_layer_count > from_layer_count
                                    ? to_layer_count
                                    : from_layer_count;

    for(unsigned long i = 0; i < max_layer_count; i++) {
        unsigned long to_i = i < to_layer_count ? i : to_layer_count - 1;
        unsigned long from_i = i < from_layer_count ? i : from_layer_count - 1;
        struct paint_canvas *to_canvas = paint_matte_get_layer(to, to_i);
        struct paint_canvas *from_canvas = paint_matte_get_layer(from, from_i);
        res = paint_canvas_blit_full(
                to_canvas,
                from_canvas);
        if(res) {
            return res;
        }
    }

    return 0;
}

__always_inline
static inline int
paint_matte_fill_pixel(
        struct paint_matte *to,
        void *pixel_data,
        unsigned long pixel_data_len,
        unsigned long format)
{
    int res;

    unsigned long to_layer_count = paint_matte_layer_count(to);
    for(unsigned long i = 0; i < to_layer_count; i++) {
        struct paint_canvas *to_canvas = paint_matte_get_layer(to, i);
        res = paint_canvas_fill_pixel(
                to_canvas,
                pixel_data,
                pixel_data_len,
                format);
        if(res) {
            return res;
        }
    }

    return 0;
}

__always_inline
static inline int
paint_matte_fill_rgba(
        struct paint_matte *to,
        uint8_t r,
        uint8_t g,
        uint8_t b,
        uint8_t a)
{
    int res;

    unsigned long to_layer_count = paint_matte_layer_count(to);
    for(unsigned long i = 0; i < to_layer_count; i++) {
        struct paint_canvas *to_canvas = paint_matte_get_layer(to, i);
        res = paint_canvas_fill_rgba(
                to_canvas,
                r,g,b,a);
        if(res) {
            return res;
        }
    }

    return 0;
}

#endif
