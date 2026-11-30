
#include "util.h"
#include "ctx.h"
#include "display.h"
#include <stdlib.h>
#include <unistd.h>
#include <threads.h>

static thrd_t render_thread;

static void
render_ctx_callback(
        struct lensd_ctx *ctx,
        void *state)
{
    struct paint_matte *matte = lensd_ctx_matte(ctx);
    double x = lensd_ctx_x_pos(ctx);
    double y = lensd_ctx_y_pos(ctx);
    double width = lensd_ctx_width(ctx);
    double height = lensd_ctx_height(ctx);
    display_blit_relative(
            matte,
            x,
            y,
            width,
            height);
            
}

static int
render_thread_main(void *state)
{
    while(lensd_running) {
        lensd_ctx_back_to_front(
                render_ctx_callback,
                NULL);
        // Sleep for 10 ms
        usleep(10000);
    }
    return 0;
}

int render_init(void)
{
    int res;
    res = thrd_create(
            &render_thread,
            render_thread_main,
            NULL);
    if(res) {
        return res;
    }
}
int render_deinit(void)
{
    int res;
    thrd_join(render_thread, &res);
    return res;
}

