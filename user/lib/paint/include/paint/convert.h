#ifndef __KANAWHA_PAINT_CONVERT_H__
#define __KANAWHA_PAINT_CONVERT_H__

#include <kanawha/gfx.h>
#include <kanawha/types.h>
#include <errno.h>
#include <ctype.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

static inline int
gfx_convert_pixel(
        unsigned long to_format,
        uint8_t to_bitoffset,
        void *to_data,
        unsigned long from_format,
        uint8_t from_bitoffset,
        void *from_data)
{
    int res;

    // Special case if the formats are the same
    if(to_format == from_format
       && !gfx_format_is_bitwise(to_format))
    {
        ssize_t len = gfx_format_pixel_byte_size(to_format);
        if(len < 0) {
            return len;
        }
        memcpy(to_data, from_data, len);
        return 0;
    }

    switch(to_format) {
        case GFX_FORMAT_RGBA32:
            return gfx_convert_pixel_to_rgba(
                    from_format,
                    from_bitoffset,
                    from_data,
                    to_data);
        default:
            break;
    }

    switch(from_format) {
        case GFX_FORMAT_RGBA32:
            return gfx_convert_pixel_from_rgba(
                    *(uint32_t*)from_data,
                    to_format,
                    to_bitoffset,
                    to_data);
        default:
            break;
    }

    // Try using RGBA as a lingua franca
    do {
        uint32_t rgba;
        res = gfx_convert_pixel_to_rgba(
                from_format,
                from_bitoffset,
                from_data,
                &rgba);
        if(res) {
            break;
        }

        res = gfx_convert_pixel_from_rgba(
                rgba,
                to_format,
                to_bitoffset,
                to_data);
        if(res) {
            break;
        }

        return 0;
    } while(0);

    return -EINVAL;
}

#endif
