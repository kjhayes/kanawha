#ifndef __LENSD__CTX_H__
#define __LENSD__CTX_H__

#include <kanawha/input.h>

struct lensd_ctx;
struct lens_client;

int ctxs_init(void);
int ctxs_deinit(void);

int
lensd_ctx_register(
        struct lens_client *client);

struct lensd_ctx *
lensd_ctx_lock_focus(void);
int
lensd_ctx_unlock_focus(void);

int
lensd_ctx_try_send_input(
        struct lensd_ctx *ctx,
        struct input_event *evt);

#endif
