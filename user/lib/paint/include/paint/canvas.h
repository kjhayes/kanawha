#ifndef __PAINT__CANVAS_H__
#define __PAINT__CANVAS_H__

#include <paint/blit.h>
#include <kanawha/gfx.h>

#ifndef __always_inline
#define __always_inline __attribute__((always_inline))
#endif

struct paint_canvas;

struct paint_canvas *
paint_canvas_create(
        void *buffer,
        unsigned long buflen,
        struct gfx_layout *layout);

int
paint_canvas_destroy(
        struct paint_canvas *);

void *
paint_canvas_buffer(
        struct paint_canvas *);
unsigned long
paint_canvas_buflen(
        struct paint_canvas *);
struct gfx_layout *
paint_canvas_layout(
        struct paint_canvas *);

__always_inline
static inline int
paint_canvas_blit(
        struct paint_canvas *to,
        struct paint_canvas *from,
        unsigned long x,
        unsigned long y)
{
    struct gfx_layout *to_layout = paint_canvas_layout(to);
    void *to_buffer = paint_canvas_buffer(to);
    unsigned long to_buflen = paint_canvas_buflen(to);

    struct gfx_layout *from_layout = paint_canvas_layout(from);
    void *from_buffer = paint_canvas_buffer(from);
    unsigned long from_buflen = paint_canvas_buflen(from);

    return paint_raw_blit(
            to_buffer,
            to_buflen,
            to_layout->width,
            to_layout->height,
            x,
            y,
            to_layout,
            from_buffer,
            from_buflen,
            from_layout->width,
            from_layout->height,
            0,
            0,
            from_layout);
}

__always_inline
static inline int
paint_canvas_blit_scaled(
        struct paint_canvas *to,
        struct paint_canvas *from,
        unsigned long x,
        unsigned long y,
        unsigned long width,
        unsigned long height)
{
    struct gfx_layout *to_layout = paint_canvas_layout(to);
    void *to_buffer = paint_canvas_buffer(to);
    unsigned long to_buflen = paint_canvas_buflen(to);

    struct gfx_layout *from_layout = paint_canvas_layout(from);
    void *from_buffer = paint_canvas_buffer(from);
    unsigned long from_buflen = paint_canvas_buflen(from);

    return paint_raw_blit(
            to_buffer,
            to_buflen,
            width,
            height,
            x,
            y,
            to_layout,
            from_buffer,
            from_buflen,
            from_layout->width,
            from_layout->height,
            0,
            0,
            from_layout);
}

__always_inline
static inline int
paint_canvas_blit_full(
        struct paint_canvas *to,
        struct paint_canvas *from)
{
    struct gfx_layout *to_layout = paint_canvas_layout(to);
    void *to_buffer = paint_canvas_buffer(to);
    unsigned long to_buflen = paint_canvas_buflen(to);

    struct gfx_layout *from_layout = paint_canvas_layout(from);
    void *from_buffer = paint_canvas_buffer(from);
    unsigned long from_buflen = paint_canvas_buflen(from);

    return paint_raw_blit(
            to_buffer,
            to_buflen,
            to_layout->width,
            to_layout->height,
            0,
            0,
            to_layout,
            from_buffer,
            from_buflen,
            from_layout->width,
            from_layout->height,
            0,
            0,
            from_layout);
}

__always_inline
static inline int
paint_canvas_fill_pixel(
        struct paint_canvas *to,
        void *pixel_data,
        unsigned long pixel_data_len,
        unsigned long format)
{
    struct gfx_layout *to_layout = paint_canvas_layout(to);
    void *to_buffer = paint_canvas_buffer(to);
    unsigned long to_buflen = paint_canvas_buflen(to);
    return paint_raw_fill_pixel(
            to_buffer,
            to_buflen,
            to_layout->width,
            to_layout->height,
            0,
            0,
            to_layout,
            pixel_data,
            pixel_data_len,
            format);
}

__always_inline
static inline int
paint_canvas_fill_rgba(
        struct paint_canvas *to,
        uint8_t r,
        uint8_t g,
        uint8_t b,
        uint8_t a)
{
    struct gfx_layout *to_layout = paint_canvas_layout(to);
    void *to_buffer = paint_canvas_buffer(to);
    unsigned long to_buflen = paint_canvas_buflen(to);
    return paint_raw_fill_rgba(
            to_buffer,
            to_buflen,
            to_layout->width,
            to_layout->height,
            0,
            0,
            to_layout,
            r,
            g,
            b,
            a);
}


#endif
