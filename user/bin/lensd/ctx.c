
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

