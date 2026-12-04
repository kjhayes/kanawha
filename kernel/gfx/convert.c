
#include <kanawha/assert.h>
#include <kanawha/panic.h>
#include <kanawha/errno.h>
#include <kanawha/gfx/convert.h>
#include <kanawha/gfx/layout.h>
#include <kanawha/stddef.h>
#include <kanawha/string.h>

static inline int
gfx_convert_pixel(unsigned long from_format,
                  void *from_data,
                  size_t from_bitoffset,
                  unsigned long to_format,
                  void *to_data,
                  size_t to_bitoffset)
{
    int res;

    uint32_t rgba;

    res = gfx_convert_pixel_to_rgba(
            from_format,
            from_bitoffset,
            from_data,
            &rgba);
    if(res)
    {
        return res;
    }

    res = gfx_convert_pixel_from_rgba(
            rgba,
            to_format,
            to_bitoffset,
            to_data);
    if(res)
    {
        return res;
    }
    return 0;
}

int
gfx_convert(struct gfx_layout *in_layout,
            void *in_buf,
            size_t in_buflen,
            struct gfx_layout *out_layout,
            void *out_buf,
            size_t out_buflen)
{
    int res;

    int in_bitwise = gfx_format_is_bitwise(in_layout->format);
    int out_bitwise = gfx_format_is_bitwise(out_layout->format);

    size_t in_bitstride = in_layout->stride;
    size_t in_bitoffset = in_layout->offset;
    if(!in_bitwise)
    {
        in_bitstride *= 8;
        in_bitoffset *= 8;
    }
    size_t out_bitstride = out_layout->stride;
    size_t out_bitoffset = out_layout->offset;
    if(!out_bitwise)
    {
        out_bitstride *= 8;
        out_bitoffset *= 8;
    }

    for(size_t y = 0; y < out_layout->height; y++)
    {
        for(size_t x = 0; x < out_layout->width; x++)
        {
            size_t out_index;
            switch(out_layout->order)
            {
            case GFX_ORDER_ROW_MAJOR:
                out_index = x + (y * out_layout->width);
                break;
            case GFX_ORDER_COLUMN_MAJOR:
                out_index = y + (x * out_layout->height);
                break;
            default:
                return -EINVAL;
            }

            size_t in_x = (x * in_layout->width) / out_layout->width;
            size_t in_y = (y * in_layout->height) / out_layout->height;

            size_t in_index;
            switch(in_layout->order)
            {
            case GFX_ORDER_ROW_MAJOR:
                in_index = in_x + (in_y * in_layout->width);
                break;
            case GFX_ORDER_COLUMN_MAJOR:
                in_index = in_y + (in_x * in_layout->height);
                break;
            default:
                return -EINVAL;
            }

            size_t in_total_bitoffset =
                ((in_index * in_bitstride) + in_bitoffset);
            size_t in_byte_offset = in_total_bitoffset / 8;
            size_t in_bit_offset = in_total_bitoffset % 8;
            size_t out_total_bitoffset =
                ((out_index * out_bitstride) + out_bitoffset);
            size_t out_byte_offset = out_total_bitoffset / 8;
            size_t out_bit_offset = out_total_bitoffset % 8;

            res = gfx_convert_pixel(in_layout->format,
                                    in_buf + in_byte_offset,
                                    in_bit_offset,
                                    out_layout->format,
                                    out_buf + out_byte_offset,
                                    out_bit_offset);
            if(res)
            {
                return res;
            }
        }
    }

#ifdef CONFIG_DEBUGGING
    if(in_layout->format == out_layout->format &&
       in_layout->order == out_layout->order &&
       in_layout->width == out_layout->width &&
       in_layout->height == out_layout->height &&
       in_layout->offset == out_layout->offset &&
       in_layout->stride == out_layout->stride)
    {
        size_t minlen = MIN(in_buflen, out_buflen);
        DEBUG_ASSERT(memcmp(in_buf, out_buf, minlen) == 0);
    }
#endif

    return 0;
}
