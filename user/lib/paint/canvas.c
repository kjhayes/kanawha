
#include <paint/canvas.h>
#include <kanawha/gfx.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>

struct paint_canvas
{
    void *buffer;
    unsigned long buflen;
    struct gfx_layout layout;
};

struct paint_canvas *
paint_canvas_create(
        void *buffer,
        unsigned long buflen,
        struct gfx_layout *layout)
{
    struct paint_canvas *c = malloc(sizeof(*c));
    if(c == NULL) {
        return NULL;
    }
    c->buffer = buffer;
    c->buflen = buflen;
    c->layout = *layout;
    return c;
}

int
paint_canvas_destroy(
        struct paint_canvas *c)
{
    free(c);
    return 0;
}

void *
paint_canvas_buffer(
        struct paint_canvas *c)
{
    return c->buffer;
}
unsigned long
paint_canvas_buflen(
        struct paint_canvas *c)
{
    return c->buflen;
}
struct gfx_layout *
paint_canvas_layout(
        struct paint_canvas *c)
{
    return &c->layout;
}
