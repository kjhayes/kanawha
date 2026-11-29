
#include "log.h"
#include <lens/lens.h>
#include <lens/window.h>
#include <paint/paint.h>
#include <paint/targa.h>
#include <errno.h>
#include <unistd.h>

int
lens_main(int argc, const char **argv)
{
    int res;
    res = lens_init();
    if(res) {
        ERROR("Failed to initialize windowing library!\n");
        return res;
    }

    struct lens_window *win;
    win = lens_open_window();
    if(win == NULL) {
        ERROR("Failed to open a window!\n");
        lens_deinit();
        return -EINVAL;
    }

    struct paint_matte *matte = lens_window_matte(win);
    if(matte == NULL) {
        ERROR("Failed to get window matte!\n");
        lens_close_window(win);
        lens_deinit();
        return -EINVAL;
    }

//    struct targa_image *tga = targa_load_path("/sys/initrd/marge.tga");
//    if(tga == NULL) {
//        ERROR("Failed to load \"marge.tga\"!\n");
//        return -EINVAL;
//    }
//
//    struct paint_image *img = targa_copy_to_paint(tga);
//    if(img == NULL) {
//        ERROR("Failed to copy \"marge.tga\" to a paint_image!\n");
//        return -EINVAL;
//    }

//    INFO("bench: Matte Layers = %d (buflen=%lu)\n",
//            (int)paint_matte_layer_count(matte),
//            paint_matte_buflen(matte));
//    for(unsigned long i = 0; i < paint_matte_layer_count(matte); i++) {
//        struct paint_canvas *layer = paint_matte_get_layer(matte, i);
//        if(layer == NULL) {
//            continue;
//        }
//        struct gfx_layout *layout = paint_canvas_layout(layer);
//        if(layout == NULL) {
//            continue;
//        }
//        INFO("bench: Layer[%lu] (%lu,%lu) (buflen=%lu) (format=%d, order=%d, stride=0x%lx, offset=0x%lx)\n",
//            i,
//            layout->width,
//            layout->height,
//            paint_canvas_buflen(layer),
//            (int)layout->format,
//            (int)layout->order,
//            layout->stride,
//            layout->offset);
//    }

    //paint_matte_blit_full(matte, paint_image_matte(img));

    for(unsigned long i = 0; i < 10; i++) {

        paint_matte_fill_rgba(matte, 0xFF, 0x00, 0x00, 0xFF);
        sleep(1);
        paint_matte_fill_rgba(matte, 0xFF, 0xFF, 0x00, 0xFF);
        sleep(1);
        paint_matte_fill_rgba(matte, 0x00, 0xFF, 0x00, 0xFF);
        sleep(1);
        paint_matte_fill_rgba(matte, 0x00, 0xFF, 0xFF, 0xFF);
        sleep(1);
        paint_matte_fill_rgba(matte, 0x00, 0x00, 0xFF, 0xFF);
        sleep(1);
        paint_matte_fill_rgba(matte, 0xFF, 0x00, 0xFF, 0xFF);
        sleep(1);
    }

    res = lens_close_window(win);
    if(res) {
        ERROR("Failed to close window!\n");
        lens_deinit();
        return res;
    }

    res = lens_deinit();
    if(res) {
        ERROR("Failed to cleanup windowing library!\n");
        return res;
    }

    return 0;
}

