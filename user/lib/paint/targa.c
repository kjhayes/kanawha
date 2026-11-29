
#include <paint/targa.h>
#include <paint/image.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TARGA_IMG_TYPE_XLIST(X,...)\
X(NONE,       0, ##__VA_ARGS__)\
X(COLORMAP,   1, ##__VA_ARGS__)\
X(TRUE_COLOR, 2, ##__VA_ARGS__)\
X(GRAYSCALE,  3, ##__VA_ARGS__)\
X(RUNLENGTH_COLORMAP,   9, ##__VA_ARGS__)\
X(RUNLENGTH_TRUE_COLOR, 10, ##__VA_ARGS__)\
X(RUNLENGTH_GRAYSCALE,  11, ##__VA_ARGS__)\
X(HUFFMAN_COLORMAP,            32, ##__VA_ARGS__)\
X(HUFFMAN_QUADTREE_COLORMAP,   33, ##__VA_ARGS__)\

enum {
#define XCASE(__NAME, __VALUE, ...)\
    TARGA_IMG_TYPE_##__NAME = __VALUE,
    TARGA_IMG_TYPE_XLIST(XCASE)
#undef XCASE
};

struct targa_header {
  uint8_t idlen;
  uint8_t colormap_type;
  uint8_t image_type;
  uint16_t cmaporig;
  uint16_t cmaplen;
  uint8_t cmapentsize;
  uint16_t x_origin;
  uint16_t y_origin;
  uint16_t width;
  uint16_t height;
  uint8_t bpp;
  uint8_t pixeltype;
} __attribute__((packed));

struct targa_image {
    struct targa_header header;
    unsigned long image_id_len;
    void *image_id;
    unsigned long colormap_len;
    void *colormap;
    unsigned long image_data_len;
    void *image_data;
};

static inline struct targa_image *
targa_image_alloc(void) {
    struct targa_image *img;
    img = malloc(sizeof(*img));
    if(img == NULL) {
        return NULL;
    }
    memset(img, 0, sizeof(*img));
    return img;
}
static inline void
targa_image_free(
        struct targa_image *img)
{
    free(img);
}

struct targa_image *
targa_load_path(const char *path)
{
    FILE *file = fopen(path, "r");
    if(file == NULL) {
        return NULL;
    }
    struct targa_image *img = targa_load_file(file);
    fclose(file);
    return img;
}

struct targa_image *
targa_load_file(FILE *file)
{
    struct targa_image *img = targa_image_alloc();
    if(img == NULL) {
        return NULL;
    }

    int amt = fread(&img->header, sizeof(img->header), 1, file);
    if(amt != 1) {
        targa_image_free(img);
        return NULL;
    }


    img->image_id_len = img->header.idlen;

    unsigned long colormap_bits = img->header.cmapentsize * img->header.cmaplen;
    img->colormap_len = colormap_bits / 8;

    unsigned long image_data_bits = img->header.bpp * img->header.width * img->header.height;
    img->image_data_len = image_data_bits / 8;

    img->image_id = malloc(img->image_id_len);
    img->colormap = malloc(img->colormap_len);
    img->image_data = malloc(img->image_data_len);
    if((img->image_id_len > 0 && img->image_id == NULL) ||
       (img->colormap_len > 0 && img->colormap == NULL) ||
       (img->image_data_len > 0 && img->image_data == NULL)) 
    {
        free(img->image_id);
        free(img->colormap);
        free(img->image_data);
        targa_image_free(img);
        return NULL;
    }

    if(img->image_id_len > 0) {
        amt = fread(img->image_id, img->image_id_len, 1, file);
        if(amt != 1) {
            free(img->image_id);
            free(img->colormap);
            free(img->image_data);
            targa_image_free(img);
            return NULL;
        }
    }
    if(img->colormap_len > 0) {
        amt = fread(img->colormap, img->colormap_len, 1, file);
        if(amt != 1) {
            free(img->image_id);
            free(img->colormap);
            free(img->image_data);
            targa_image_free(img);
            return NULL;
        }
    }
    if(img->image_data_len > 0) {
        amt = fread(img->image_data, img->image_data_len, 1, file);
        if(amt != 1) {
            free(img->image_id);
            free(img->colormap);
            free(img->image_data);
            targa_image_free(img);
            return NULL;
        }
    }

    return img;
}

int
targa_image_destroy(
        struct targa_image *img)
{
    free(img->image_id);
    free(img->colormap);
    free(img->image_data);
    targa_image_free(img);
    return 0;
}

struct paint_image *
targa_copy_to_paint(
        struct targa_image *tga)
{
    unsigned long uncompressed_datalen;
    switch(tga->header.image_type) {
        case TARGA_IMG_TYPE_COLORMAP:
        case TARGA_IMG_TYPE_TRUE_COLOR:
        case TARGA_IMG_TYPE_GRAYSCALE:
            uncompressed_datalen = tga->image_data_len;
            break;
            // Handle Compressed Formats
            // TODO
            fprintf(stderr, "COMPRESSED\n");
        default:
            return NULL;
    }

    uint8_t uncompressed_img_type = TARGA_IMG_TYPE_NONE;
    void *uncompressed_data = malloc(uncompressed_datalen);
    switch(tga->header.image_type) {
        case TARGA_IMG_TYPE_COLORMAP:
        case TARGA_IMG_TYPE_TRUE_COLOR:
        case TARGA_IMG_TYPE_GRAYSCALE:
            memcpy(uncompressed_data, tga->image_data, uncompressed_datalen);
            uncompressed_img_type = tga->header.image_type;
            break;
        default:
            free(uncompressed_data);
            return NULL;
    }

    uint8_t unmapped_img_type = TARGA_IMG_TYPE_NONE;
    unsigned long unmapped_datalen;
    void *unmapped_data;
    unsigned long bpp;
    switch(uncompressed_img_type) {
        case TARGA_IMG_TYPE_COLORMAP:
            // TODO
            bpp = tga->header.cmapentsize;
            free(uncompressed_data);
            fprintf(stderr, "COLORMAP\n");
            return NULL;
        default:
            unmapped_datalen = uncompressed_datalen;
            unmapped_data = uncompressed_data;
            unmapped_img_type = uncompressed_img_type;
            bpp = tga->header.bpp;
            break;
    }

    unsigned long format = GFX_FORMAT_UNDEFINED;
    unsigned long stride = 0;
    switch(unmapped_img_type) {
        case TARGA_IMG_TYPE_TRUE_COLOR:
            switch(bpp) {
                case 32:
                    format = GFX_FORMAT_BGRA32;
                    stride = 4;
                    break;
                case 24:
                    format = GFX_FORMAT_BGR24;
                    stride = 3;
                    break;
                default:
                    fprintf(stderr, "TRUECOLOR(bpp=%lu)\n",
                            (unsigned long)bpp);
                    free(unmapped_data);
                    return NULL;
            }
            break;
        case TARGA_IMG_TYPE_GRAYSCALE:
            if(bpp != 8) {
                fprintf(stderr, "GRAYSCALE(bpp=%lu)\n",
                        (unsigned long)bpp);
                free(unmapped_data);
                return NULL;
            }
            format = GFX_FORMAT_MONO8;
            stride = 1;
            break;
        default:
        case TARGA_IMG_TYPE_COLORMAP:
        case TARGA_IMG_TYPE_NONE:
            free(unmapped_data);
            return NULL;
    }

    // Not sure if this is correct KJH
    unsigned long order = GFX_ORDER_ROW_MAJOR;
    
    struct gfx_layout layout = {
        .offset = 0,
        .width = tga->header.width,
        .height = tga->header.width,
        .order = order,
        .format = format,
        .stride = stride,
    };

    struct paint_image *img;
    img = paint_image_create(&layout);
    if(img == NULL) {
        fprintf(stderr, "paint_image_create returned NULL!\n");
        return NULL;
    }

    struct paint_matte *matte = paint_image_matte(img);
    if(matte == NULL) {
        fprintf(stderr, "paint_image_matte returned NULL!\n");
        paint_image_destroy(img);
        return NULL;
    }

    struct paint_canvas *data_canvas =
        paint_canvas_create(
                unmapped_data,
                unmapped_datalen,
                &layout);
    if(data_canvas == NULL) {
        paint_image_destroy(img);
        return NULL;
    }

    paint_canvas_blit_full(
            paint_matte_get_layer(matte, 0),
            data_canvas);

    paint_canvas_destroy(data_canvas);

    return img;
}
