
#include <paint/sizing.h>
#include <kanawha/gfx.h>

unsigned long
paint_gfx_layout_min_buflen(
        struct gfx_layout *layout)
{
    unsigned long lines;
    unsigned long strides;
    switch(layout->order) {
        case GFX_ORDER_ROW_MAJOR:
            lines = layout->height;
            strides = layout->width;
            break;
        case GFX_ORDER_COLUMN_MAJOR:
            lines = layout->width;
            strides = layout->height;
            break;
        default:
            return 0;
    }

    unsigned long linelen = strides * layout->stride;
    unsigned long linestride = layout->linestride;

    unsigned long linebuflen = linelen < linestride ? linestride : linelen;

    return layout->offset + (linebuflen * lines);
}

