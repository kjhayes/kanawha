#ifndef __ELK_KANAWHA__FB_HELPERS_H__
#define __ELK_KANAWHA__FB_HELPERS_H__

#include <kanawha/fb.h>
#include <kanawha/file.h>
#include <stddef.h>
#include <stdint.h>

struct kfb *
kfb_open(const char *path);
int
kfb_close(struct kfb *buffer);

struct kfb *
kfb_attach(fd_t file);
int
kfb_deattach(struct kfb *buffer);

unsigned long
kfb_num_modes(
        struct kfb *buffer);
struct fb_mode_info *
kfb_mode_info(
        struct kfb *buffer,
        int mode);

int
kfb_get_mode(struct kfb *buffer);
int
kfb_set_mode(struct kfb *buffer, int mode);

int
kfb_flush(struct kfb *buffer);

struct paint_matte *
kfb_matte(
        struct kfb *buffer);

// Simple helpers
static inline struct fb_mode_info *
kfb_current_mode_info(
        struct kfb *buffer)
{
    return kfb_mode_info(buffer, kfb_get_mode(buffer));
}

static inline unsigned long
kfb_layer_count(
        struct kfb *buffer)
{
    struct fb_mode_info *info =
        kfb_current_mode_info(buffer);
    if(info == NULL) {
        return 0;
    }
    return info->layer_count;
}

int
kfb_set_mode_highest_quality(
        struct kfb *buffer);

#endif
