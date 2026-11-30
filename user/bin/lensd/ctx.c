
#include "ctx.h"
#include <lens/server.h>
#include <stdlib.h>
#include <errno.h>
#include <semaphore.h>
#include <elk/list.h>

static sem_t lensd_ctx_lock;
static struct lensd_ctx *focused = NULL;
static list_t lensd_ctx_list;

struct lensd_ctx {
    struct lens_client *client;
    list_node_t list_node;
    double x;
    double y;
    double width;
    double height;
};

int
ctxs_init(void)
{
    sem_init(&lensd_ctx_lock, 0, 1);
    list_init(&lensd_ctx_list);
    return 0;
}
int
ctxs_deinit(void)
{
    // TODO
    return 0;
}

static inline void
lensd_ctx_lock_acquire(void)
{
    while(sem_wait(&lensd_ctx_lock)) {}
}
static inline void
lensd_ctx_lock_release(void)
{
    sem_post(&lensd_ctx_lock);
}

static inline struct lensd_ctx *
lensd_ctx_alloc(void)
{
    struct lensd_ctx *ctx;
    ctx = malloc(sizeof(*ctx));
    if(ctx == NULL) {
        return NULL;
    }
    return ctx;
}
static inline void
lensd_ctx_free(
        struct lensd_ctx *ctx)
{
    free(ctx);
}

int
lensd_ctx_register(
        struct lens_client *client)
{
    struct lensd_ctx *ctx = lensd_ctx_alloc();
    if(ctx == NULL) {
        return -ENOMEM;
    }
    ctx->client = client;
    ctx->x = 0.1;
    ctx->y = 0.1;
    ctx->width = 0.8;
    ctx->height = 0.8;
    lensd_ctx_lock_acquire();
    list_push_tail(&lensd_ctx_list, &ctx->list_node);
    if(focused == NULL) {
        focused = ctx;
    }
    lensd_ctx_lock_release();
    return 0;
}

struct lensd_ctx *
lensd_ctx_lock_focus(void)
{
    lensd_ctx_lock_acquire();
    if(focused == NULL) {
        lensd_ctx_lock_release();
        return NULL;
    }
    return focused;
}
int
lensd_ctx_unlock_focus(void)
{
    lensd_ctx_lock_release();
}

int
lensd_ctx_try_send_input(
        struct lensd_ctx *ctx,
        struct input_event *evt)
{
    return lens_client_try_send_input(
            ctx->client,
            evt);
}

int
lensd_ctx_back_to_front(
        void(*callback)(
            struct lensd_ctx *ctx,
            void *state),
        void *state)
{
    lensd_ctx_lock_acquire();
    list_node_t *iter = list_begin(&lensd_ctx_list);
    while(iter) {
        struct lensd_ctx *ctx =
            container_of(iter, struct lensd_ctx, list_node);
        (*callback)(ctx, state);
        iter = list_next(&lensd_ctx_list, iter);
    }
    lensd_ctx_lock_release();
    return 0;
}

struct paint_matte *
lensd_ctx_matte(
        struct lensd_ctx *ctx)
{
    return lens_client_matte(ctx->client);
}

double
lensd_ctx_x_pos(
        struct lensd_ctx *ctx)
{
    return ctx->x;
}
double
lensd_ctx_y_pos(
        struct lensd_ctx *ctx)
{
    return ctx->y;
}
double
lensd_ctx_width(
        struct lensd_ctx *ctx)
{
    return ctx->width;
}
double
lensd_ctx_height(
        struct lensd_ctx *ctx)
{
    return ctx->height;
}

