#ifndef __KANAWHA__UAPI_GFX_H__
#define __KANAWHA__UAPI_GFX_H__

#include <stdint.h>
#include <kanawha/errno.h>

// Layer Pixel Format
#define GFX_FORMAT_UNDEFINED (0)

// Little Endian, Single Byte Per Each of R (Red) G (Green) B (Blue) A (Alpha)
#define GFX_FORMAT_RGBA32 (1)
#define GFX_FORMAT_BGRA32 (2)
#define GFX_FORMAT_GRBA32 (3)
#define GFX_FORMAT_GBRA32 (4)
#define GFX_FORMAT_RBGA32 (5)
#define GFX_FORMAT_BRGA32 (6)

// 8-bit, 16-bit, etc. monochromatic brightness
#define GFX_FORMAT_MONO8 (7)
#define GFX_FORMAT_MONO16 (8)
#define GFX_FORMAT_MONO32 (9)
#define GFX_FORMAT_MONO64 (10)

#define GFX_FORMAT_ASCII (11)    // Single byte ascii character
#define GFX_FORMAT_VGA_CHAR (12) // Single byte VGA character
#define GFX_FORMAT_VGA_ATTR (13) // Single byte VGA attribute

#define GFX_FORMAT_BYTE_R3G3B2                                                 \
    (16) // Single byte with bit layout  | b1 | b0 | g2 | g1 | g0 | r2 | r1 |
         // r0
         // |
#define GFX_FORMAT_BYTE_R1G1B1I1 (17) // bit layout | 0000 | i0 | b0 | g0 | r0 |
#define GFX_FORMAT_BYTE_R1G2B1 (18)   // bit layout | 0000 | b0 | g1 | g0 | r0 |

#define GFX_FORMAT_BIT_MONO                                                    \
    (19) // Monochrome (BITWISE) (most significant bit on left)

// 24-bit RGB Permutations
#define GFX_FORMAT_RGB24 (21)
#define GFX_FORMAT_BGR24 (22)
#define GFX_FORMAT_GRB24 (23)
#define GFX_FORMAT_GBR24 (24)
#define GFX_FORMAT_RBG24 (25)
#define GFX_FORMAT_BRG24 (26)

// Order of pixels in the layer
#define GFX_ORDER_UNDEFINED (0)
#define GFX_ORDER_ROW_MAJOR (1)
#define GFX_ORDER_COLUMN_MAJOR (2)

static inline int
gfx_format_is_bitwise(unsigned long format)
{
    switch(format)
    {
    case GFX_FORMAT_BIT_MONO:
        return 1;
    }
    return 0;
}

struct gfx_layout
{
    unsigned long format; // GFX_FORMAT_*
    unsigned long order;  // GFX_ORDER_*

    unsigned long width;  // in pixels
    unsigned long height; // in pixels

    unsigned long offset; // Offset before the first pixel
                          // in this layer.
                          // (byte or bit depending on format)

    unsigned long stride; // Stride between pixels
                          // (1 for a single (byte/bit) per pixel)
                          // (byte or bit depending on format)
    unsigned long linestride; // Stride between lines
                              // (1 for a single (byte/bit) per line)
                              // (whether "line" means "row" or "column"
                              //  depends on GFX_ORDER_*)
};

// Helper Functions
static inline unsigned long
gfx_format_pixel_byte_size(
        unsigned long format)
{
    switch(format)
    {
    case GFX_FORMAT_MONO8:
    case GFX_FORMAT_BYTE_R1G1B1I1:
    case GFX_FORMAT_BYTE_R3G3B2:
    case GFX_FORMAT_ASCII:
    case GFX_FORMAT_VGA_CHAR:
    case GFX_FORMAT_VGA_ATTR:
        return 1;
    case GFX_FORMAT_MONO16:
        return 2;
    case GFX_FORMAT_RGB24:
    case GFX_FORMAT_RBG24:
    case GFX_FORMAT_GRB24:
    case GFX_FORMAT_GBR24:
    case GFX_FORMAT_BRG24:
    case GFX_FORMAT_BGR24:
        return 3;
    case GFX_FORMAT_MONO32:
    case GFX_FORMAT_RGBA32:
    case GFX_FORMAT_RBGA32:
    case GFX_FORMAT_GRBA32:
    case GFX_FORMAT_GBRA32:
    case GFX_FORMAT_BRGA32:
    case GFX_FORMAT_BGRA32:
        return 4;
    case GFX_FORMAT_MONO64:
        return 8;
    }
    return -EINVAL;
}

static inline int 
gfx_layout_pixel_offset(
        unsigned long x,
        unsigned long y,
        const struct gfx_layout *layout,
        unsigned long *byte_offset,
        unsigned long *bit_offset)
{
    unsigned long byte = 0;
    unsigned long bit = 0;

    if(x >= layout->width || y >= layout->height) {
        return -EINVAL;
    }


    if(gfx_format_is_bitwise(layout->format))
    {
        switch(layout->order) {
            case GFX_ORDER_ROW_MAJOR:
                bit = ((x * layout->stride) + (y * layout->linestride));
                break;
            case GFX_ORDER_COLUMN_MAJOR:
                bit = ((y * layout->stride) + (x * layout->linestride));
                break;
            default:
                return -EINVAL;
        }

        byte = bit >> 3; // bit / 8
        bit = bit & 0x7; // bit % 8
    }
    else {
        switch(layout->order) {
            case GFX_ORDER_ROW_MAJOR:
                byte = ((x * layout->stride) + (y * layout->linestride));
                break;
            case GFX_ORDER_COLUMN_MAJOR:
                byte = ((y * layout->stride) + (x * layout->linestride));
                break;
            default:
                return -EINVAL;
        }
        byte += layout->offset;
        bit = 0;
    }

    if(byte_offset) {
        *byte_offset = byte;
        *bit_offset = bit;
    }

    return 0;
}

static inline int
gfx_convert_pixel_to_rgba(
        unsigned long format,
        uint8_t bitoffset,
        const void *data,
        uint32_t *rgba_out)
{
    uint8_t tmp_byte;
    uint8_t r = 0;
    uint8_t g = 0;
    uint8_t b = 0;
    uint8_t a = 0xFF;
    switch(format)
    {
    case GFX_FORMAT_RGBA32:
        *(uint32_t *)rgba_out = *(const uint32_t *)data;
        return 0;
    case GFX_FORMAT_RBGA32:
        r = ((const uint8_t *)data)[0];
        b = ((const uint8_t *)data)[1];
        g = ((const uint8_t *)data)[2];
        a = ((const uint8_t *)data)[3];
        break;
    case GFX_FORMAT_BRGA32:
        b = ((const uint8_t *)data)[0];
        r = ((const uint8_t *)data)[1];
        g = ((const uint8_t *)data)[2];
        a = ((const uint8_t *)data)[3];
        break;
    case GFX_FORMAT_BGRA32:
        b = ((const uint8_t *)data)[0];
        g = ((const uint8_t *)data)[1];
        r = ((const uint8_t *)data)[2];
        a = ((const uint8_t *)data)[3];
        break;
    case GFX_FORMAT_GBRA32:
        g = ((const uint8_t *)data)[0];
        b = ((const uint8_t *)data)[1];
        r = ((const uint8_t *)data)[2];
        a = ((const uint8_t *)data)[3];
        break;
    case GFX_FORMAT_GRBA32:
        g = ((const uint8_t *)data)[0];
        r = ((const uint8_t *)data)[1];
        b = ((const uint8_t *)data)[2];
        a = ((const uint8_t *)data)[3];
        break;
    case GFX_FORMAT_RGB24:
        r = ((const uint8_t *)data)[0];
        g = ((const uint8_t *)data)[1];
        b = ((const uint8_t *)data)[2];
        a = 0xFF;
        break;
    case GFX_FORMAT_RBG24:
        r = ((const uint8_t *)data)[0];
        b = ((const uint8_t *)data)[1];
        g = ((const uint8_t *)data)[2];
        a = 0xFF;
        break;
    case GFX_FORMAT_BRG24:
        b = ((const uint8_t *)data)[0];
        r = ((const uint8_t *)data)[1];
        g = ((const uint8_t *)data)[2];
        a = 0xFF;
        break;
    case GFX_FORMAT_BGR24:
        b = ((const uint8_t *)data)[0];
        g = ((const uint8_t *)data)[1];
        r = ((const uint8_t *)data)[2];
        a = 0xFF;
        break;
    case GFX_FORMAT_GBR24:
        g = ((const uint8_t *)data)[0];
        b = ((const uint8_t *)data)[1];
        r = ((const uint8_t *)data)[2];
        a = 0xFF;
        break;
    case GFX_FORMAT_GRB24:
        g = ((const uint8_t *)data)[0];
        r = ((const uint8_t *)data)[1];
        b = ((const uint8_t *)data)[2];
        a = 0xFF;
        break;
    case GFX_FORMAT_MONO8:
        r = ((const uint8_t *)data)[0];
        g = ((const uint8_t *)data)[0];
        b = ((const uint8_t *)data)[0];
        a = 0xFF;
        break;
    case GFX_FORMAT_MONO16:
        r = (((const uint16_t *)data)[0])>>8;
        g = (((const uint16_t *)data)[0])>>8;
        b = (((const uint16_t *)data)[0])>>8;
        a = 0xFF;
        break;
    case GFX_FORMAT_MONO32:
        r = (((const uint32_t *)data)[0])>>24;
        g = (((const uint32_t *)data)[0])>>24;
        b = (((const uint32_t *)data)[0])>>24;
        a = 0xFF;
        break;
    case GFX_FORMAT_MONO64:
        r = (((const uint64_t *)data)[0])>>56;
        g = (((const uint64_t *)data)[0])>>56;
        b = (((const uint64_t *)data)[0])>>56;
        a = 0xFF;
        break;
    case GFX_FORMAT_BYTE_R1G1B1I1:
        tmp_byte = *(const uint8_t *)data;
        r = ((tmp_byte >> 0) & 1);
        g = ((tmp_byte >> 1) & 1);
        b = ((tmp_byte >> 2) & 1);
        tmp_byte = ((tmp_byte >> 3) & 1) ? 0xFF : 0x80;
        r *= tmp_byte;
        g *= tmp_byte;
        b *= tmp_byte;
        a = 0xFF;
        break;
    case GFX_FORMAT_VGA_ATTR:
        tmp_byte = *(const uint8_t *)data >> 4;
        r = ((tmp_byte >> 0) & 1);
        g = ((tmp_byte >> 1) & 1);
        b = ((tmp_byte >> 2) & 1);
        tmp_byte = ((tmp_byte >> 3) & 1) ? 0xFF : 0x80;
        r *= tmp_byte;
        g *= tmp_byte;
        b *= tmp_byte;
        a = 0xFF;
        break;
    case GFX_FORMAT_ASCII:
    case GFX_FORMAT_VGA_CHAR:
        tmp_byte = *(const uint8_t *)data;
        if(tmp_byte != ' ')
        {
            r = 0xB0;
            g = 0xB0;
            b = 0xB0;
            a = 0xFF;
        }
        else
        {
            r = 0x00;
            g = 0x00;
            b = 0x00;
            a = 0x00;
        }
        break;
    case GFX_FORMAT_BIT_MONO:
        if((*(uint8_t *)data >> bitoffset) & 0b1)
        {
            r = 0xFF;
            g = 0xFF;
            b = 0xFF;
            a = 0xFF;
        }
        else
        {
            r = 0x00;
            g = 0x00;
            b = 0x00;
            a = 0x00;
        }
        return 0;
    }

    *(uint32_t *)rgba_out =
        r | ((uint32_t)g << 8) | ((uint32_t)b << 16) | ((uint32_t)a << 24);

    return 0;
}

static inline int
gfx_convert_pixel_from_rgba(
        uint32_t rgba,
        unsigned long format,
        uint8_t bitoffset,
        uint8_t *to_data)
{
    uint8_t tmp_byte;
    uint8_t *rgba_bytes = (uint8_t *)&rgba;
    uint32_t r = rgba_bytes[0];
    uint32_t g = rgba_bytes[1];
    uint32_t b = rgba_bytes[2];
    uint32_t a = rgba_bytes[3];

    switch(format)
    {
    case GFX_FORMAT_RGBA32:
        *(uint32_t *)to_data = rgba;
        return 0;
    case GFX_FORMAT_RBGA32:
        *(uint32_t *)to_data = r | (b << 8) | (g << 16) | (a << 24);
        return 0;
    case GFX_FORMAT_BRGA32:
        *(uint32_t *)to_data = b | (r << 8) | (g << 16) | (a << 24);
        return 0;
    case GFX_FORMAT_BGRA32:
        *(uint32_t *)to_data = b | (g << 8) | (r << 16) | (a << 24);
        return 0;
    case GFX_FORMAT_GBRA32:
        *(uint32_t *)to_data = g | (b << 8) | (r << 16) | (a << 24);
        return 0;
    case GFX_FORMAT_GRBA32:
        *(uint32_t *)to_data = g | (r << 8) | (b << 16) | (a << 24);
        return 0;
    case GFX_FORMAT_RGB24:
        to_data[0] = r;
        to_data[1] = g;
        to_data[2] = b;
        return 0;
    case GFX_FORMAT_RBG24:
        to_data[0] = r;
        to_data[1] = b;
        to_data[2] = g;
        return 0;
    case GFX_FORMAT_GRB24:
        to_data[0] = g;
        to_data[1] = r;
        to_data[2] = b;
        return 0;
    case GFX_FORMAT_GBR24:
        to_data[0] = g;
        to_data[1] = b;
        to_data[2] = r;
        return 0;
    case GFX_FORMAT_BRG24:
        to_data[0] = b;
        to_data[1] = r;
        to_data[2] = g;
        return 0;
    case GFX_FORMAT_BGR24:
        to_data[0] = b;
        to_data[1] = g;
        to_data[2] = r;
        return 0;
    case GFX_FORMAT_MONO8:
        *(uint8_t *)to_data = (r + b + g) / 3;
        return 0;
    case GFX_FORMAT_MONO16:
        *(uint16_t *)to_data = ((r + b + g) / 3) << 8;
        return 0;
    case GFX_FORMAT_MONO32:
        *(uint32_t *)to_data = ((r + b + g) / 3) << 24;
        return 0;
    case GFX_FORMAT_MONO64:
        *(uint64_t *)to_data = (uint64_t)((r + b + g) / 3) << 56;
        return 0;
    }

    uint8_t avg = (r + b + g) / 3;
    switch(format)
    {
    case GFX_FORMAT_BYTE_R1G1B1I1:
        *(uint8_t *)to_data = (r >= 0x60) | ((g >= 0x60) << 1) |
                              ((b >= 0x60) << 2) | ((avg >= 0x80) << 3);
        return 0;
    case GFX_FORMAT_BYTE_R3G3B2:
        *(uint8_t *)to_data = (((r >> 5) & 0b111) << 0) |
                              (((g >> 5) & 0b111) << 3) |
                              (((b >> 6) & 0b011) << 6);
        return 0;
    case GFX_FORMAT_VGA_CHAR:
    case GFX_FORMAT_ASCII:
    {
        char c;
        if(avg > 0xC0)
        {
            c = '@';
        }
        else if(avg > 0x80)
        {
            c = '#';
        }
        else if(avg > 0x40)
        {
            c = '*';
        }
        else if(avg > 0x20)
        {
            c = '.';
        }
        else
        {
            c = ' ';
        }
        *(uint8_t *)to_data = c;
        return 0;
    }
    case GFX_FORMAT_VGA_ATTR:
        tmp_byte = ((r >= 0x80) | ((g >= 0x80) << 1) | ((b >= 0x80) << 2) |
                    ((avg >= 0xF0) << 3))
                   << 4;
        tmp_byte |= ((r >= 0x40) | ((g >= 0x40) << 1) | ((b >= 0x40) << 2) |
                     ((avg >= 0xA0) << 3));
        *(uint8_t *)to_data = tmp_byte;
        return 0;
    case GFX_FORMAT_BIT_MONO:
        if(avg > 0x80)
        {
            *(uint8_t *)to_data |= (1 << bitoffset);
        }
        else
        {
            *(uint8_t *)to_data &= ~(1 << bitoffset);
        }
        return 0;
    }

    return -EINVAL;
}

#endif
