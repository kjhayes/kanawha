#include <lens/lens.h>
#include <lens/server.h>
#include <kanawha/gfx.h>
#include <stdio.h>
#include <unistd.h>
#include <kanawha/syscall.h>

#include "ctx.h"
#include "display.h"
#include "input.h"
#include "util.h"
#include "render.h"
#include "mouse.h"

int lensd_running = 1;
int lensd_verbose = 1;

static const char *fb_dev_path = "/dev/fb/";
static const char *input_dev_path = "/dev/input/";

#define DEFAULT_WIDTH 400
#define DEFAULT_HEIGHT 400
static struct gfx_layout default_layers[] = {
    {
        .order = GFX_ORDER_ROW_MAJOR,
        .format = GFX_FORMAT_RGBA32,
        .stride = 4,
        .linestride = 4 * DEFAULT_WIDTH,
        .offset = 0,
        .width = DEFAULT_WIDTH,
        .height = DEFAULT_HEIGHT,
    },
};
#define DEFAULT_NUM_LAYERS (sizeof(default_layers) / sizeof(default_layers[0]))

int main(int argc, const char **argv)
{
    int res;

    lensd_running = 1;

    lens_init(); 
    mouse_init();
    ctxs_init();
    display_init();
    input_init();
    render_init();

    add_all_displays(fb_dev_path);
    add_all_inputs(input_dev_path);

    display_clear_all();

    while(lensd_running) {
        struct lens_client *client;
        client = lens_accept_client(
                DEFAULT_NUM_LAYERS,
                default_layers);
        if(client == NULL) {
            ERROR("failed to accept client!\n");
            continue;
        }

        res = lensd_ctx_register(client);
        if(res) {
            ERROR("failed to register context for client window!\n");
            break;
        }

//        struct paint_matte *matte = lens_client_matte(client);
//        if(matte == NULL) {
//            ERROR("failed to get window matte!\n");
//            break;
//        }
//
//        while(1) {
//            res = display_blit_all(
//                    matte,
//                    0,
//                    0,
//                    DEFAULT_WIDTH,
//                    DEFAULT_HEIGHT);
//            if(res) {
//                ERROR("failed to blit window to all displays!\n");
//                break;
//            }
//        }

//        lens_close_client(client);
    }

    render_deinit();
    input_deinit();
    display_deinit();
    ctxs_deinit();
    mouse_deinit();
    lens_deinit();

    return 0;
}

