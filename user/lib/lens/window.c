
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

