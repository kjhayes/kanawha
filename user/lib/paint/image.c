
#include <paint/image.h>
#include <paint/canvas.h>
#include <paint/matte.h>
#include <kanawha/gfx.h>
#include <stdlib.h>
#include <errno.h>

struct paint_image {
    void *buffer;
    unsigned long buflen;
    struct paint_matte *matte;
};

struct paint_image *
paint_image_create_empty(
        unsigned long buflen)
{
    // Round up to a 4kb page
    buflen +=  0xFFFUL;
    buflen &= ~0xFFFUL;

    void *buffer = malloc(buflen);
    if(buffer == NULL) {
        return NULL;
    }
    memset(buffer, 0, buflen);

    struct paint_image *image = malloc(sizeof(struct paint_image));
    if(image == NULL) {
        free(buffer);
        return NULL;
    }

    image->buffer = buffer;
    image->buflen = buflen;
    
    struct paint_matte *matte;
    matte = paint_matte_create(buffer,
                               buflen);
    if(matte == NULL) {
        free(buffer);
        free(image);
        return NULL;
    }

    image->matte = matte;

    return image;
}
struct paint_image *
paint_image_create(
        struct gfx_layout *layout)
{
    return paint_image_create_layered(1,layout);
}
struct paint_image *
paint_image_create_layered(
        unsigned long layer_count,
        struct gfx_layout *layer_layouts)
{
    int res;

    if(layer_count <= 0) {
        fprintf(stderr, "paint_image_create_layered: layer_count = 0!\n");
        return NULL;
    }

    unsigned long buflen = 0;
    for(unsigned long i = 0; i < layer_count; i++) {
        struct gfx_layout *layout = &layer_layouts[i];
        unsigned long pixels = layout->height * layout->width;
        unsigned long req_buflen = layout->offset + (pixels * layout->stride);
        if(req_buflen > buflen) {
            buflen = req_buflen;
        }
    }

    if(buflen == 0) {
        fprintf(stderr, "paint_image_create_layered: buflen = 0!\n");
        return NULL;
    }

    struct paint_image *img;
    img = paint_image_create_empty(buflen);
    if(img == NULL) {
        fprintf(stderr, "paint_image_create_layered: paint_image_create_empty returned NULL!\n");
        return NULL;
    }

    for(unsigned long i = 0; i < layer_count; i++) {
        struct gfx_layout *layout = &layer_layouts[i];
        res = paint_image_add_layer(img, layout);
        if(res) {
            fprintf(stderr, "paint_image_create_layered: failed to add layer!\n");
            paint_image_destroy(img);
            return NULL;
        }
    }

    return img;
}

int
paint_image_destroy(
        struct paint_image *img)
{
    paint_matte_destroy(img->matte);
    free(img->buffer);
    free(img);
    return 0;
}

int
paint_image_add_layer(
        struct paint_image *img,
        struct gfx_layout *layout)
{
    if(img->matte == NULL) {
        return -EINVAL;
    }
    return paint_matte_add_layer(img->matte, layout);
}

struct paint_matte *
paint_image_matte(
        struct paint_image *img)
{
    return img->matte;
}

