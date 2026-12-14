
#include <lens/window.h>
#include <lens/conn.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>

#include <sock/socket.h>
#include <sock/conn.h>

struct lens_window
{
    struct lens_conn *conn;
};

struct lens_window *
lens_open_window(void)
{
    struct lens_window *window;
    window = malloc(sizeof(*window));
    if(window == NULL) {
        return NULL;
    }

    window->conn = lens_conn_connect();
    if(window->conn == NULL) {
        free(window);
        return NULL;
    }

    return window;
}

int
lens_close_window(
        struct lens_window *window)
{
    lens_conn_close(window->conn);
    free(window);
    return 0;
}

static int
_lens_window_handle_notif(
        struct lens_window *window,
        lens_notify_t notif)
{
    switch(notif) {
        case LENS_NOTIFY_RELOAD_MATTE:
            return lens_conn_reload_matte(window->conn);
        default:
            return -EINVAL;
    }
    return 0;
}

int
lens_window_poll(
        struct lens_window *window)
{
    int res;
    lens_notify_t notif;
    res = lens_conn_poll_for_notif(
            window->conn,
            &notif);
    if(res) {
        if(res == -EWOULDBLOCK) {
            return 0;
        }
        return res;
    }

    return _lens_window_handle_notif(window,notif);

}
int
lens_window_wait(
        struct lens_window *window)
{
    int res;
    lens_notify_t notif;
    res = lens_conn_wait_for_notif(
            window->conn,
            &notif);
    if(res) {
        return res;
    }

    return _lens_window_handle_notif(window,notif);
}

struct paint_matte *
lens_window_matte(
        struct lens_window *window)
{
    return lens_conn_matte(window->conn);
}

int
lens_window_get_input(
        struct lens_window *window,
        struct input_event *evt)
{
    return lens_conn_recv_input(
            window->conn,
            evt);
}
int
lens_window_try_get_input(
        struct lens_window *window,
        struct input_event *evt)
{
    return lens_conn_try_recv_input(
            window->conn,
            evt);
}

int
lens_window_modeset(
        struct lens_window *window,
        unsigned long num_layers,
        struct gfx_layout *layers)
{
    int res;
    res = lens_conn_matte_modeset(
            window->conn,
            num_layers,
            layers);
    if(res) {
        return res;
    }

    res = lens_conn_notify(
            window->conn,
            LENS_NOTIFY_RELOAD_MATTE);
    if(res) {
        return res;
    }

    return 0;
}

