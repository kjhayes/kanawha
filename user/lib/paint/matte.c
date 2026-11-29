
#include <paint/matte.h>
#include <kanawha/gfx.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>

struct paint_matte {
    void *buffer;
    unsigned long buflen;

    unsigned long layer_buffer_len;
    unsigned long layer_count;
    struct paint_canvas **layers;
};

struct paint_matte *
paint_matte_create(
        void *buffer,
        unsigned long buflen)
{
    struct paint_matte *matte;
    matte = malloc(sizeof(*matte));
    if(matte == NULL) {
        return NULL;
    }
    matte->buffer = buffer;
    matte->buflen = buflen;
    matte->layer_buffer_len = 0;
    matte->layer_count = 0;
    matte->layers = NULL;
    return matte;
}
int
paint_matte_destroy(
        struct paint_matte *matte)
{
    free(matte->layers);
    matte->layers = NULL;
    free(matte);
    return 0;
}

static inline int
paint_matte_grow_layer_buffer(
        struct paint_matte *matte)
{
    unsigned long newlen = matte->layer_buffer_len * 2;
    if(newlen == 0) {
        newlen = 0x4;
    }
    struct paint_canvas **newbuf =
        realloc(matte->layers, sizeof(struct paint_canvas *) * newlen);
    if(newbuf == NULL) {
        return -ENOMEM;
    }
    matte->layers = newbuf;
    matte->layer_buffer_len = newlen;
    return 0;
}

int
paint_matte_add_layer(
        struct paint_matte *matte,
        struct gfx_layout *layout)
{
    int res;
    while(matte->layer_buffer_len <= matte->layer_count) {
        res = paint_matte_grow_layer_buffer(matte);
        if(res) {
            return res;
        }
    }

    struct paint_canvas *canvas =
        paint_canvas_create(
            matte->buffer,
            matte->buflen,
            layout);
    if(canvas == NULL) {
        return -ENOMEM;
    }

    matte->layers[matte->layer_count] = canvas;
    matte->layer_count++;

    return 0;
}

unsigned long
paint_matte_layer_count(
        struct paint_matte *matte)
{
    return matte->layer_count;
}

struct paint_canvas *
paint_matte_get_layer(
        struct paint_matte *matte,
        unsigned long index)
{
    if(index >= matte->layer_count) {
        return NULL;
    }
    return matte->layers[index];
}

void *
paint_matte_buffer(
        struct paint_matte *matte)
{
    return matte->buffer;
}
unsigned long
paint_matte_buflen(
        struct paint_matte *matte)
{
    return matte->buflen;
}
