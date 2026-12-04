#ifndef __KANAWHA_PAINT_BLIT_H__
#define __KANAWHA_PAINT_BLIT_H__

#include <paint/convert.h>

#include <kanawha/gfx.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#ifndef __always_inline
#define __always_inline __attribute__((always_inline))
#endif

extern const char PAINT_ASCII_DOWNSAMPLE_TABLE[512];

__always_inline
static inline int
paint_blit_pixel(
        unsigned long to_format,
        uint8_t to_bitoffset,
        void *to_data,
        unsigned long from_format,
        uint8_t from_bitoffset,
        void *from_data)
{
    int res;
    uint32_t rgba;
    res = gfx_convert_pixel_to_rgba(
            from_format,
            from_bitoffset,
            from_data,
            &rgba);
    if(res) {
        return res;
    }

    //if((rgba & 0xFF000000U) == 0) {
    //    // This is fully transparent
    //    // TODO: Blending
    //    return 0;
    //}

    res = gfx_convert_pixel_from_rgba(
            rgba,
            to_format,
            to_bitoffset,
            to_data);
    if(res) {
        return res;
    }

    return 0;
}

__always_inline
static inline int
paint_get_pixel_loc(
        void *buffer,
        const size_t buflen,
        const struct gfx_layout *layout,
        const unsigned long x,
        const unsigned long y,
        void **ptr_out,
        uint8_t *bitoffset_out)
{
    int res;
    unsigned long offset;
    unsigned long bitoffset;
    res = gfx_layout_pixel_offset(
            x,y,
            layout,
            &offset,
            &bitoffset);
    if(res) {
        return res;
    }

    if(offset >= buflen) {
        return -EINVAL;
    }

    // Bounds checking the full pixel
    // unsigned long pixel_len = gfx_format_pixel_byte_size(layout->format);
    // if(offset + pixel_len > buflen) {
    //     return NULL;
    // }

    void *ptr = buffer + offset;

    if(ptr_out) {
        *ptr_out = ptr;
    }
    if(bitoffset_out) {
        *bitoffset_out = bitoffset;
    }

    return 0;
}

__always_inline
static inline int
paint_sample(
        void *to_pixel,
        const unsigned long to_pixel_format,
        unsigned long to_bitoffset,
        void *from_buffer,
        const size_t from_buflen,
        const size_t from_offset_x,
        const size_t from_offset_y,
        const size_t from_width,
        const size_t from_height,
        const struct gfx_layout *from_layout)
{
    // Do the simplest thing and sample the top left
    // pixel only 

    int res;

    if(from_width == 1 && from_height == 1) {
        void *from_pixel;
        uint8_t from_bitoffset;
        res = paint_get_pixel_loc(
                from_buffer,
                from_buflen,
                from_layout,
                from_offset_x,
                from_offset_y,
                &from_pixel,
                &from_bitoffset);
        if(res) {
            return res;
        }
        return paint_blit_pixel(
                to_pixel_format,
                to_bitoffset,
                to_pixel,
                from_layout->format,
                from_bitoffset,
                from_pixel);
    }

    uint32_t rgba_grid[from_width * from_height];

    for(size_t fyi = 0; fyi < from_height; fyi++) {
    for(size_t fxi = 0; fxi < from_width; fxi++) {

        void *from_pixel;
        uint8_t from_bitoffset;
        res = paint_get_pixel_loc(
                from_buffer,
                from_buflen,
                from_layout,
                from_offset_x + fxi,
                from_offset_y + fyi,
                &from_pixel,
                &from_bitoffset);
        if(from_pixel == NULL) {
            rgba_grid[fxi + (fyi * from_width)] = 0;
        } else {
            res = paint_blit_pixel(
                    GFX_FORMAT_RGBA32,
                    0,
                    &rgba_grid[fxi + (fyi * from_width)],
                    from_layout->format,
                    from_bitoffset,
                    from_pixel);
            if(res) {
                return res;
            }
        }

    }}

    // Downscale the RGBA grid

    switch(to_pixel_format) {
        case GFX_FORMAT_VGA_CHAR:
        case GFX_FORMAT_ASCII:
            {
                // Compute a "brightness grid"
                uint16_t avg_br = 0;
                uint8_t br_grid[from_width * from_height];
                for(int i = 0; i < from_width * from_height; i++) {
                    uint32_t br = 0;
                    uint8_t *rgb = (uint8_t*)&rgba_grid[i];
                    uint8_t *a = rgb + 3;
                    if(*a < 0x80) {
                        br_grid[i] = 0;
                        continue;
                    }
                    for(int c = 0; c < 3; c++) {
                        br += rgb[c];
                    }
                    br /= 3;
                    br_grid[i] = br;
                    avg_br += br;
                }
                avg_br /= (from_width * from_height);

                uint16_t brightness[3*3] = {0};
                size_t br_w = ((double)from_width/3);
                size_t br_h = ((double)from_height/3);
                if(br_w < 1) {
                    br_w = 1;
                }
                if(br_h < 1) {
                    br_h = 1;
                }
                for(size_t by = 0; by < 3; by++) {
                for(size_t bx = 0; bx < 3; bx++) {
                    double px = ((double)bx/3);
                    double py = ((double)by/3);
                    size_t br_x = px * from_width;
                    size_t br_y = py * from_height;

                    int n = 0;
                    for(size_t y = br_y; y < (br_y + br_h) && y < from_height; y++) {
                    for(size_t x = br_x; x < (br_x + br_w) && x < from_width; x++) {
                        brightness[bx + (by * 2)] += br_grid[x + (y * from_width)];
                        n++;
                    }}
                    if(n > 0) {
                        brightness[bx + (by * 2)] /= n;
                    }
                }}

                uint16_t index = 0;
                int popcount = 0;
                for(size_t i = 0; i < 3*3; i++) {
                    if(brightness[i] >= 0x10 && brightness[i] > avg_br) {
                        popcount++;
                        index |= (1<<(8-i));
                    }
                }

                char c = PAINT_ASCII_DOWNSAMPLE_TABLE[index];
                if(c == 0) {
                    for(int i = 0; i < 9; i++) {
                        char near = PAINT_ASCII_DOWNSAMPLE_TABLE[index ^ (1<<i)];
                        if(near != 0) {
                            c = near;
                            break;
                        }
                    }
                }
                if(c == 0) {
                    if(popcount < 4) {
                        c = ' ';
                    } else {
                        c = '@';
                    }
                }
                *((char*)to_pixel) = c;
                return 0;
            }
            break;
        default:
            break;
    }

    // Average the RGBA values
    uint32_t r = 0;
    uint32_t g = 0;
    uint32_t b = 0;
    uint32_t a = 0;
    for(size_t i = 0; i < from_width * from_height; i++) {
        uint32_t rgba = rgba_grid[i];
        r += (rgba>>0) & 0xFF;
        g += (rgba>>8) & 0xFF;
        b += (rgba>>16) & 0xFF;
        a += (rgba>>24) & 0xFF;
    }

    r /= (from_width * from_height);
    g /= (from_width * from_height);
    b /= (from_width * from_height);
    a /= (from_width * from_height);

    uint32_t final_rgba = (r<<0) | (g<<8) | (b<<16) | (a<<24);

    return paint_blit_pixel(
            to_pixel_format,
            to_bitoffset,
            to_pixel,
            GFX_FORMAT_RGBA32,
            0,
            &final_rgba);
}

__always_inline
static inline int
paint_raw_blit_with_transform(
        void *to,
        const size_t to_len,
        const size_t to_width,
        const size_t to_height,
        const ssize_t to_offset_x,
        const ssize_t to_offset_y,
        const struct gfx_layout *to_layout,
        void *from,
        const size_t from_len,
        const size_t from_width,
        const size_t from_height,
        const ssize_t from_offset_x,
        const ssize_t from_offset_y,
        const struct gfx_layout *from_layout,
        void *xform_state,
        const int(*xform)(void *pix, unsigned long format, void *state)
        )
{
    int res;

    double prop_w = ((double)1.0 / to_width);
    double prop_h = ((double)1.0 / to_height);

    size_t fw = prop_w * from_width;
    if(fw < 1) {
        fw = 1;
    }
    size_t fh = prop_h * from_height;
    if(fh < 1) {
        fh = 1;
    }

    if(to_offset_x >= to_layout->width) {
        return 0;
    }
    if(to_offset_y >= to_layout->height) {
        return 0;
    }

    unsigned long to_end_x = to_width + to_offset_x;
    unsigned long to_end_y = to_height + to_offset_y;

    unsigned long to_width_clipped = to_width;
    if(to_end_x > to_layout->width) {
        to_width_clipped -= to_end_x - to_layout->width;
    }
    unsigned long to_height_clipped = to_height;
    if(to_end_y > to_layout->height) {
        to_height_clipped -= to_end_y - to_layout->height;
    }

    for(size_t tyi = 0; tyi < to_height_clipped; tyi++) {
    for(size_t txi = 0; txi < to_width_clipped; txi++) {

        void *to_data;
        uint8_t to_bitoffset;
        res = paint_get_pixel_loc(
                to,
                to_len,
                to_layout,
                to_offset_x + txi,
                to_offset_y + tyi,
                &to_data,
                &to_bitoffset);
        if(to_data == NULL) {
            continue;
        }

        double prop_x = ((double)txi / to_width);
        double prop_y = ((double)tyi / to_height);

        size_t fxi = prop_x * from_width;
        size_t fyi = prop_y * from_height;

        if(fxi >= from_width) {
            fxi = from_width-1;
        }
        if(fyi >= from_height) {
            fyi = from_height-1;
        }

        if(fxi + fw > from_width) {
            fw = from_width - fxi;
        }
        if(fyi + fh > from_height) {
            fh = from_height - fyi;
        }

        paint_sample(
                to_data,
                to_layout->format,
                to_bitoffset,
                from,
                from_len,
                from_offset_x + fxi,
                from_offset_y + fyi,
                fw,
                fh,
                from_layout);

        if(xform) {
            (*xform)(to_data, to_layout->format, xform_state);
        }
    }}

    return 0;
}

__always_inline
static inline int
paint_raw_blit(
         void *to,
         const size_t to_len,
         const size_t to_width,
         const size_t to_height,
         const ssize_t to_off_x,
         const ssize_t to_off_y,
         const struct gfx_layout *to_layout,
         void *from,
         const size_t from_len,
         const size_t from_width,
         const size_t from_height,
         const ssize_t from_off_x,
         const ssize_t from_off_y,
         const struct gfx_layout *from_layout)
{
    return paint_raw_blit_with_transform(
            to,
            to_len,
            to_width,
            to_height,
            to_off_x,
            to_off_y,
            to_layout,
            from,
            from_len,
            from_width,
            from_height,
            from_off_x,
            from_off_y,
            from_layout,
            NULL,
            NULL);
}

__always_inline
static inline int
paint_raw_fill_pixel(
         void *to,
         const size_t to_len,
         const size_t to_width,
         const size_t to_height,
         const ssize_t to_off_x,
         const ssize_t to_off_y,
         const struct gfx_layout *to_layout,
         void *pixel_data,
         const unsigned long pixel_data_len,
         const unsigned long format)
{
    const struct gfx_layout pixel_layout = {
        .order = GFX_ORDER_ROW_MAJOR,
        .width = 1,
        .height = 1,
        .stride = 0,
        .linestride = 0,
        .format = format,
        .offset = 0,
    };

    return paint_raw_blit(
            to,
            to_len,
            to_width,
            to_height,
            to_off_x,
            to_off_y,
            to_layout,
            pixel_data,
            pixel_data_len,
            1,
            1,
            0,
            0,
            &pixel_layout);
}

__always_inline
static inline int
paint_raw_fill_rgba(
         void *to,
         const size_t to_len,
         const size_t to_width,
         const size_t to_height,
         const ssize_t to_off_x,
         const ssize_t to_off_y,
         const struct gfx_layout *to_layout,
         const uint8_t r,
         const uint8_t g,
         const uint8_t b,
         const uint8_t a)
{
    uint8_t rgba[4] = {
        r, g, b, a
    };
    return paint_raw_fill_pixel(
            to,
            to_len,
            to_width,
            to_height,
            to_off_x,
            to_off_y,
            to_layout,
            (void*)&rgba,
            4,
            GFX_FORMAT_RGBA32);
}

#endif
