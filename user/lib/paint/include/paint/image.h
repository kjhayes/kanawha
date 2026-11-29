#ifndef __PAINT__IMAGE_H__
#define __PAINT__IMAGE_H__

#include <paint/blit.h>
#include <paint/canvas.h>
#include <paint/matte.h>
#include <kanawha/gfx.h>

struct paint_image *
paint_image_create_empty(
        unsigned long buflen);
struct paint_image *
paint_image_create(
        struct gfx_layout *layout);
struct paint_image *
paint_image_create_layered(
        unsigned long layer_count,
        struct gfx_layout *layer_layouts);
int
paint_image_destroy(
        struct paint_image *img);

struct paint_matte *
paint_image_matte(
        struct paint_image *img);

int
paint_image_add_layer(
        struct paint_image *img,
        struct gfx_layout *layout);

#endif
