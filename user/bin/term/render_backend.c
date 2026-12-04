
#include "render.h"
#include <errno.h>
#include <stdlib.h>
#include <paint/paint.h>
#include <lens/window.h>

struct render_ctx
{
    struct lens_window *window;
};

struct render_ctx *
create_lens_render_ctx(struct lens_window *window)
{
    struct render_ctx *ctx = malloc(sizeof(struct render_ctx));
    if(ctx == NULL)
    {
        return NULL;
    }
    ctx->window = window;
    return ctx;
}

int
destroy_render_ctx(struct render_ctx *ctx)
{
    free(ctx);
    return 0;
}

int
render_ctx_begin(
        struct terminal_data *tdata,
        struct render_ctx *ctx,
        int layer,
        struct gfx_layout *gfx,
        void **buffer,
        size_t *buflen)
{
    //    TODO
//    lens_window_lock_gfx(ctx->lensd.window);
//    struct lens_gfx_info *info;
//    info = lens_window_get_gfx_info(ctx->lensd.window);
//    if(info == NULL || layer >= info->num_layers) {
//        lens_window_unlock_gfx(ctx->lensd.window);
//        return -EINVAL;
//    }
//    void *frame = lens_window_get_gfx_frame(ctx->lensd.window);
//    *gfx = info->layer_layout[layer];
//    *buffer = frame;
//    *buflen = info->frame_size;
    return 0;
}

int
render_ctx_end(struct terminal_data *tdata, struct render_ctx *ctx, int layer, int flush)
{
    //    TODO
//    lens_window_unlock_gfx(ctx->lensd.window);
//    if(flush) {
//        lens_window_flush(ctx->lensd.window);
//    }
    return 0;
}
