#ifndef __LENS__CONN_H__
#define __LENS__CONN_H__

struct lens_conn;
#include <kanawha/gfx.h>
#include <kanawha/input.h>

// Client
struct lens_conn *
lens_conn_accept(void);

// Window
struct lens_conn *
lens_conn_connect(void);

int
lens_conn_close(
        struct lens_conn *);
int
lens_conn_finalize_config(
        struct lens_conn *);

// Painting
int
lens_conn_matte_modeset(
        struct lens_conn *,
        unsigned long num_layers,
        struct gfx_layout *layers);
int
lens_conn_reload_matte(
        struct lens_conn *);
struct paint_matte *
lens_conn_matte(
        struct lens_conn *);

// Input

// Blocking
int
lens_conn_send_input(
        struct lens_conn *conn,
        struct input_event *evt);
// Non-Blocking (Returns -EWOULDBLOCK)
int
lens_conn_try_send_input(
        struct lens_conn *conn,
        struct input_event *evt);

// Blocking
int
lens_conn_recv_input(
        struct lens_conn *conn,
        struct input_event *evt);
// Non-Blocking (Returns -EWOULDBLOCK)
int
lens_conn_try_recv_input(
        struct lens_conn *conn,
        struct input_event *evt);

typedef enum {

    LENS_NOTIFY_RELOAD_MATTE,

} lens_notify_t;

int
lens_conn_notify(
        struct lens_conn *conn,
        lens_notify_t notif);
int
lens_conn_try_notify(
        struct lens_conn *conn,
        lens_notify_t notif);
int
lens_conn_wait_for_notif(
        struct lens_conn *conn,
        lens_notify_t *notif);
int
lens_conn_poll_for_notif(
        struct lens_conn *conn,
        lens_notify_t *notif);

#endif
