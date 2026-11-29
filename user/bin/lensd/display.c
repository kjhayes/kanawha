
#include "display.h"
#include "util.h"

#include <kfb/kfb.h>
#include <paint/canvas.h>
#include <paint/matte.h>
#include <semaphore.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

struct display
{
    char *path;

    struct kfb *fb;

    list_node_t list_node;
};

sem_t display_lock;
list_t display_list;
struct display *primary_display = NULL;

int
display_init(void)
{
    sem_init(&display_lock, 1, 1);
    list_init(&display_list);
    return 0;
}

int
display_deinit(void)
{
    sem_destroy(&display_lock);

    list_node_t *iter;
    while(1) {
        iter = list_pop_head(&display_list);
        struct display *disp;
        disp = container_of(iter, struct display, list_node);

        kfb_close(disp->fb);
        free(disp);
    }

    return 0;
}

int
add_display(const char *path)
{
    int res;

    struct display *disp;
    disp = malloc(sizeof(*disp));
    if(disp == NULL) {
        return -ENOMEM;
    }
    memset(disp, 0, sizeof(*disp));

    disp->path = strdup(path);
    if(disp->path == NULL) {
        free(disp);
        return -ENOMEM;
    }

    disp->fb = kfb_open(path);
    if(disp->fb == NULL) {
        free(disp->path);
        free(disp);
        return -ENXIO;
    }

    res = kfb_set_mode_highest_quality(disp->fb);
    if(res) {
        kfb_close(disp->fb);
        free(disp->path);
        free(disp);
        return res;
    }

    while(sem_wait(&display_lock)) {}
    list_push_tail(&display_list, &disp->list_node);
    if(primary_display == NULL) {
        primary_display = disp;
    }
    sem_post(&display_lock);
    return 0;
}

static inline int
foreach_display(
        int(*callback)(struct display *disp, void *state),
        void *state)
{
    while(sem_wait(&display_lock)) {}
    list_node_t *iter;
    iter = list_begin(&display_list);
    while(iter) {
        struct display *disp = container_of(iter, struct display, list_node);
        (*callback)(disp, state);
        iter = list_next(&display_list, iter);
    }
    sem_post(&display_lock);
    return 0;
}

static int
display_callback_flush(
        struct display *disp,
        void *state)
{
    return kfb_flush(disp->fb);
}

int
display_flush_all(void)
{
    return foreach_display(
            display_callback_flush,
            NULL);
}

static int
display_callback_clear(
        struct display *disp,
        void *state)
{
    struct paint_matte *matte = kfb_matte(disp->fb);
    if(matte == NULL) {
        return -EINVAL;
    }
    paint_matte_fill_rgba(matte, 0xFF, 0xFF, 0xFF, 0xFF);
    kfb_flush(disp->fb);
    return 0;
}

int
display_clear_all(void)
{
    return foreach_display(
            display_callback_clear,
            NULL);
}

struct display_blit_matte_state {
    struct paint_matte *matte;
    unsigned long x;
    unsigned long y;
    unsigned long width;
    unsigned long height;
};

static int
display_callback_blit_matte(
        struct display *disp,
        void *vstate)
{
    struct display_blit_matte_state *state = vstate;
    struct paint_matte *disp_matte = kfb_matte(disp->fb);
    if(disp_matte == NULL) {
        return -EINVAL;
    }

    struct paint_matte *matte = state->matte;

    paint_matte_blit_scaled(
            disp_matte,
            matte,
            state->x,
            state->y,
            state->width,
            state->height);

    kfb_flush(disp->fb);
    return 0;
}

int
display_blit_all(
        struct paint_matte *matte,
        unsigned long x,
        unsigned long y,
        unsigned long width,
        unsigned long height)
{
    struct display_blit_matte_state state = {
        .matte = matte,
        .x = x,
        .y = y,
        .width = width,
        .height = height,
    };
    return foreach_display(
            display_callback_blit_matte,
            &state);
}

int
displays_lock(void) {
    while(sem_wait(&display_lock)) {}
}
int
displays_unlock(void) {
    sem_post(&display_lock);
}

struct display *
display_get_primary(void)
{
    return primary_display;
}

static int
add_display_callback(
        const char *path)
{
    add_display(path);
    return 0;
}

int
add_all_displays(const char *dir_path) {
    foreach_in_dir(dir_path, add_display_callback);
}

