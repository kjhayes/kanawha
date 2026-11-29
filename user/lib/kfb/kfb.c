
#include <ctype.h>
#include <errno.h>
#include <paint/paint.h>
#include <paint/matte.h>
#include <kanawha/fb.h>
#include <kanawha/file.h>
#include <kanawha/syscall.h>
#include <kfb/kfb.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>

struct kfb
{
    fd_t buffer_file;
    fd_t mode_set_file;
    fd_t mode_info_file;

    unsigned long num_modes;
    struct fb_mode_info **mode_infos;

    int current_mode;

    unsigned long buffer_map_len;
    void *buffer_map;

    struct paint_matte *matte;
};

// Direct access to the device
static int
__kfb_direct_set_mode_info(struct kfb *fb, int mode)
{
    char strbuf[64];
    snprintf(strbuf, 64, "%d", mode);
    strbuf[64 - 1] = '\0';

    kanawha_sys_seek(fb->mode_info_file, 0, SEEK_SET);

    size_t len = strlen(strbuf);

    ssize_t total_written = 0;
    while(total_written < len)
    {
        ssize_t written = kanawha_sys_write(fb->mode_info_file,
                                            strbuf + total_written,
                                            len - total_written);
        if(written < 0)
        {
            // Error
            return written;
        }
        total_written += written;
        if(written == 0)
        {
            break;
        }
    }
    kanawha_sys_flush(fb->mode_info_file, 0);
    return 0;
}

static int
__kfb_direct_set_mode(struct kfb *fb, int mode)
{
    char strbuf[64];
    snprintf(strbuf, 64, "%d", mode);
    strbuf[64 - 1] = '\0';

    kanawha_sys_seek(fb->mode_set_file, 0, SEEK_SET);

    size_t len = strlen(strbuf);

    ssize_t total_written = 0;
    while(total_written < len)
    {
        ssize_t written = kanawha_sys_write(fb->mode_set_file,
                                            strbuf + total_written,
                                            len - total_written);
        if(written < 0)
        {
            // Error
            return written;
        }
        total_written += written;
        if(written == 0)
        {
            break;
        }
    }
    kanawha_sys_flush(fb->mode_set_file, 0);
    return 0;
}

static struct fb_mode_info *
__kfb_direct_load_mode_info(struct kfb *fb)
{
    kanawha_sys_seek(fb->mode_info_file, 0, SEEK_SET);
    size_t size = kanawha_sys_seek(fb->mode_info_file, 0, SEEK_END);

    if(size == 0)
    {
        // Mode does not exist
        return NULL;
    }

    struct fb_mode_info *info = malloc(size);
    if(info == NULL)
    {
        return NULL;
    }
    memset(info, 0, size);

    kanawha_sys_seek(fb->mode_info_file, 0, SEEK_SET);

    size_t total_read = 0;
    while(total_read < size)
    {
        ssize_t read = kanawha_sys_read(fb->mode_info_file, info, size);
        if(read < 0)
        {
            free(info);
            return NULL;
        }
        total_read += read;
        if(read == 0)
        {
            break;
        }
    }

    return info;
}

static int
__kfb_direct_unload_mode_info(struct fb_mode_info *info)
{
    free(info);
    return 0;
}

int
__kfb_direct_get_mode(struct kfb *fb)
{
    int current_mode;
    kanawha_sys_seek(fb->mode_set_file, 0, SEEK_SET);
    char mode_strbuf[64];
    int total_read = 0;
    while(total_read < 64)
    {
        ssize_t read = kanawha_sys_read(fb->mode_set_file,
                                        mode_strbuf + total_read,
                                        64 - total_read);
        if(read < 0)
        {
            // Error
            return read;
        }
        total_read += read;
        if(read == 0)
        {
            break;
        }
    }
    mode_strbuf[total_read - 1] = '\0';
    current_mode = atoi(mode_strbuf);
    return current_mode;
}

static inline int
__kfb_unload_matte(
        struct kfb *fb)
{
    if(fb->matte == NULL) {
        return 0;
    }
    paint_matte_destroy(fb->matte);
    fb->matte = NULL;
    return 0;
}

static inline int
__kfb_load_matte(
        struct kfb *fb)
{
    int res;
    if(fb->matte) {
        res = __kfb_unload_matte(fb);
        if(res) {
            return res;
        }
    }

    struct paint_matte *matte;
    matte = paint_matte_create(
            fb->buffer_map,
            fb->buffer_map_len);
    if(matte == NULL) {
        return -ENOMEM;
    }

    struct fb_mode_info *info = kfb_current_mode_info(fb);
    if(info == NULL) {
        paint_matte_destroy(matte);
        return -EINVAL;
    }

    unsigned long num_layers = info->layer_count;
    for(size_t i = 0; i < num_layers; i++) {
        struct fb_layer_info *linfo = &info->layer_infos[i];
        res = paint_matte_add_layer(
                matte,
                &linfo->layout);
        if(res) {
            paint_matte_destroy(matte);
            return res;
        }
    }

    fb->matte = matte;

    return 0;
}

static inline int
__kfb_unload_buffer(
        struct kfb *fb)
{
    int res;
    res = __kfb_unload_matte(fb);
    if(res) {
        return res;
    }
    if(fb->buffer_map || fb->buffer_map_len) {
        res = kanawha_sys_munmap(fb->buffer_map);
        if(res) {
            return res;
        }
        fb->buffer_map = NULL;
        fb->buffer_map_len = 0;
    }
    return 0;
}

static inline int
__kfb_load_buffer(
        struct kfb *fb)
{
    int res;

    struct fb_mode_info *info;
    info = kfb_current_mode_info(fb);
    if(info == NULL) {
        return -EINVAL;
    }

    if(fb->buffer_map != NULL) {
        res = __kfb_unload_buffer(fb);
        if(res) {
            return res;
        }
    }

    // Round up to a page
    fb->buffer_map_len = (info->buffer_size + 0xFFFUL) & ~0xFFFUL;

    res = kanawha_sys_mmap(
            fb->buffer_file,
            0,
            &fb->buffer_map,
            fb->buffer_map_len,
            MMAP_SHARED | MMAP_PROT_WRITE | MMAP_PROT_READ);
    if(res) {
        fb->buffer_map = 0;
        fb->buffer_map_len = 0;
        return res;
    }

    res = __kfb_load_matte(fb);
    if(res) {
        __kfb_unload_buffer(fb);
        return 0;
    }

    return 0;
}

struct kfb *
kfb_open(const char *path)
{
    int res;

    fd_t buffer_file;

#ifdef PATHBUFLEN
#undef PATHBUFLEN
#endif
#define PATHBUFLEN 128
    char path_buf[PATHBUFLEN];

    snprintf(path_buf, PATHBUFLEN, "%s", path);
    path_buf[PATHBUFLEN - 1] = '\0';
    res = kanawha_sys_open(path_buf,
                           FILE_PERM_READ | FILE_PERM_WRITE,
                           0,
                           &buffer_file);
    if(res)
    {
        return NULL;
    }

    struct kfb *fb = kfb_attach(buffer_file);
    kanawha_sys_close(buffer_file);

    return fb;
}

int
kfb_close(struct kfb *fb)
{
    return kfb_deattach(fb);
}

struct kfb *
kfb_attach(fd_t dev_file)
{
    int res;

    // Open the three important subfiles
    fd_t buffer_file;
    fd_t mode_set_file;
    fd_t mode_info_file;

    buffer_file = dup(dev_file);

    mode_set_file = buffer_file;
    res = kanawha_sys_open("mode",
                           FILE_PERM_READ | FILE_PERM_WRITE,
                           FILE_MODE_OPEN_RELATIVE,
                           &mode_set_file);
    if(res)
    {
        kanawha_sys_close(buffer_file);
        return NULL;
    }

    mode_info_file = buffer_file;
    res = kanawha_sys_open("info",
                           FILE_PERM_READ | FILE_PERM_WRITE,
                           FILE_MODE_OPEN_RELATIVE,
                           &mode_info_file);
    if(res)
    {
        kanawha_sys_close(buffer_file);
        kanawha_sys_close(mode_set_file);
        return NULL;
    }

    // Allocate the structure
    struct kfb *fb = malloc(sizeof(struct kfb));
    if(fb == NULL)
    {
        kanawha_sys_close(buffer_file);
        kanawha_sys_close(mode_set_file);
        kanawha_sys_close(mode_info_file);
        return NULL;
    }
    memset(fb, 0, sizeof(struct kfb));
    fb->buffer_file = buffer_file;
    fb->mode_set_file = mode_set_file;
    fb->mode_info_file = mode_info_file;

    // Allocate a growing buffer for loading point info(s)
    unsigned long mode_info_buflen = 0x4;
    fb->mode_infos = malloc(sizeof(struct fb_mode_info *) * mode_info_buflen);
    if(fb->mode_infos == NULL) {
        kanawha_sys_close(fb->buffer_file);
        kanawha_sys_close(fb->mode_set_file);
        kanawha_sys_close(fb->mode_info_file);
        free(fb);
        return NULL;
    }

    // Iterate loading all mode infos until we
    // have the total number of modes and all of their
    // layer layouts loaded into memory.
    fb->num_modes = 0;
    while(1) {
        res = __kfb_direct_set_mode_info(fb, fb->num_modes);
        if(res) {
            break;
        }

        struct fb_mode_info *info;
        info = __kfb_direct_load_mode_info(fb);
        if(info == NULL)
        {
            break;
        }

        while(fb->num_modes >= mode_info_buflen) {
            unsigned long new_len = mode_info_buflen * 2;
            struct fb_mode_info **new =
                realloc(fb->mode_infos,
                        sizeof(struct fb_mode_info *) * new_len);
            if(new == NULL) {
                __kfb_direct_unload_mode_info(info);
                for(size_t i = 0; i < fb->num_modes; i++) {
                    __kfb_direct_unload_mode_info(
                            fb->mode_infos[i]);
                }
                free(fb->mode_infos);
                kanawha_sys_close(fb->buffer_file);
                kanawha_sys_close(fb->mode_set_file);
                kanawha_sys_close(fb->mode_info_file);
                free(fb);
                return NULL;
            }
            fb->mode_infos = new;
            mode_info_buflen = new_len;
        }

        fb->mode_infos[fb->num_modes] = info;
        fb->num_modes++;
    }

    // Shrink the mode_info buffer to fit the actual length
    if(mode_info_buflen > fb->num_modes) {
        struct fb_mode_info **new =
            realloc(fb->mode_infos,
                    sizeof(struct fb_mode_info *) * fb->num_modes);
        if(new == NULL) {
            for(size_t i = 0; i < fb->num_modes; i++) {
                __kfb_direct_unload_mode_info(
                        fb->mode_infos[i]);
            }
            free(fb->mode_infos);
            kanawha_sys_close(fb->buffer_file);
            kanawha_sys_close(fb->mode_set_file);
            kanawha_sys_close(fb->mode_info_file);
            free(fb);
            return NULL;
        }
        fb->mode_infos = new;
    }

    // Read the current mode directly,
    // from now on we will use "fb->current_mode"
    // as a cache for the mode and assume
    // no one will change it out from underneath us.
    fb->current_mode = __kfb_direct_get_mode(fb);
    fb->matte = NULL;
    fb->buffer_map = 0;
    fb->buffer_map_len = 0;
    res = __kfb_load_buffer(fb);
    if(res) {
        for(size_t i = 0; i < fb->num_modes; i++) {
            __kfb_direct_unload_mode_info(
                    fb->mode_infos[i]);
        }
        free(fb->mode_infos);
        kanawha_sys_close(fb->buffer_file);
        kanawha_sys_close(fb->mode_set_file);
        kanawha_sys_close(fb->mode_info_file);
        free(fb);
        return NULL;
    }

    return fb;
}
int
kfb_deattach(struct kfb *fb)
{
    __kfb_unload_buffer(fb);

    for(size_t i = 0; i < fb->num_modes; i++) {
        __kfb_direct_unload_mode_info(fb->mode_infos[i]);
        fb->mode_infos[i] = NULL;
    }
    free(fb->mode_infos);

    kanawha_sys_close(fb->buffer_file);
    kanawha_sys_close(fb->mode_set_file);
    kanawha_sys_close(fb->mode_info_file);
    free(fb);
    return 0;
}

unsigned long
kfb_num_modes(
        struct kfb *fb)
{
    return fb->num_modes;
}

struct fb_mode_info *
kfb_mode_info(struct kfb *fb, int mode)
{
    if(mode >= fb->num_modes) {
        return NULL;
    }
    return fb->mode_infos[mode];
}

int
kfb_get_mode(
        struct kfb *kfb)
{
    return kfb->current_mode;
}

int
kfb_set_mode(struct kfb *fb, int mode)
{
    int res;

    if(mode >= fb->num_modes) {
        return -EINVAL;
    }

    // Unload any buffer we have mapped
    res = __kfb_unload_buffer(fb);
    if(res) {
        return res;
    }

    res = __kfb_direct_set_mode(fb, mode);
    if(res)
    {
        // Try reloading the old buffer
        int reload_res;
        reload_res = __kfb_load_buffer(fb);
        if(reload_res) {
            abort(); // shit shit shit shit
        }
        return res;
    }

    fb->current_mode = mode;

    res = __kfb_load_buffer(fb);
    if(res) {
        // Uh-Oh
        abort();
    }

    return 0;
}

int
kfb_flush(struct kfb *buffer)
{
    return kanawha_sys_flush(buffer->buffer_file, 0);
}

struct paint_matte *
kfb_matte(
        struct kfb *fb)
{
    return fb->matte;
}

static inline unsigned long
gfx_format_bpp(
        unsigned long format)
{
    switch(format) {
        case GFX_FORMAT_BYTE_R1G1B1I1:
            return 4;
        case GFX_FORMAT_BYTE_R3G3B2:
            return 8;
        case GFX_FORMAT_ASCII:
            return 8;
        case GFX_FORMAT_VGA_CHAR:
        case GFX_FORMAT_VGA_ATTR:
            return 8;
        case GFX_FORMAT_MONO16:
            return 16;
        case GFX_FORMAT_MONO8:
            return 8;
        case GFX_FORMAT_RGB24:
        case GFX_FORMAT_RBG24:
        case GFX_FORMAT_GRB24:
        case GFX_FORMAT_GBR24:
        case GFX_FORMAT_BRG24:
        case GFX_FORMAT_BGR24:
            return 24;
        case GFX_FORMAT_MONO32:
        case GFX_FORMAT_RGBA32:
        case GFX_FORMAT_RBGA32:
        case GFX_FORMAT_GRBA32:
        case GFX_FORMAT_GBRA32:
        case GFX_FORMAT_BRGA32:
        case GFX_FORMAT_BGRA32:
            return 32;
        case GFX_FORMAT_MONO64:
            return 64;
        default:
            return 0;
    }
}

static inline unsigned long
fb_mode_info_quality(
        struct fb_mode_info *info)
{
    // For now just compute the maximum resolution
    // of any layer in the mode
    unsigned long qual = 1;
    for(int i = 0; i < info->layer_count; i++) {
        struct fb_layer_info *linfo;
        linfo = &info->layer_infos[i];
        unsigned long res = linfo->layout.width * linfo->layout.height;
        unsigned long bpp= gfx_format_bpp(linfo->layout.format);
        unsigned long lqual = res * (1UL<<bpp);
        qual *= lqual;
    }
    return qual;
}

int
kfb_set_mode_highest_quality(
        struct kfb *fb)
{
    int best_mode = 0;
    unsigned long best_qual = 0;
    int num_modes = kfb_num_modes(fb);
    for(int i = 0; i < num_modes; i++) {
        struct fb_mode_info *info = kfb_mode_info(fb, i);
        if(info == NULL) {
            continue;
        }
        unsigned long qual = fb_mode_info_quality(info); 
        if(qual > best_qual) {
            best_mode = i;
            best_qual = qual;
            continue;
        }
    }

    return kfb_set_mode(fb, best_mode);
}

