
#include <lens/server.h>
#include <lens/conn.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>

#include <sock/socket.h>
#include <sock/conn.h>

struct lens_client {
    struct lens_conn *conn;
};

struct lens_client *
lens_accept_client(
        unsigned long num_layers,
        struct gfx_layout *layers)
{
    int res;

    struct lens_client *client;
    client = malloc(sizeof(*client));
    if(client == NULL) {
        return NULL;
    }

    client->conn = lens_conn_accept(); 

    res = lens_conn_matte_modeset(
            client->conn,
            num_layers,
            layers);
    if(res) {
        lens_conn_finalize_config(client->conn);
        lens_conn_close(client->conn);
        free(client);
        return NULL;;
    }

    lens_conn_finalize_config(client->conn);

    return client;
}

int
lens_close_client(
        struct lens_client *client)
{
    lens_conn_close(client->conn);
    free(client);
    return 0;
}

static int
_lens_client_handle_notif(
        struct lens_client *client,
        lens_notify_t notif)
{
    switch(notif) {
        case LENS_NOTIFY_RELOAD_MATTE:
            return lens_conn_reload_matte(client->conn);
        default:
            return -EINVAL;
    }
}

int
lens_client_poll(
        struct lens_client *client)
{
    int res;
    lens_notify_t notif;

    res = lens_conn_poll_for_notif(
            client->conn,
            &notif);
    if(res) {
        if(res == -EWOULDBLOCK) {
            return 0;
        }
        return res;
    }

    return _lens_client_handle_notif(
            client,
            notif);
}
int
lens_client_wait(
        struct lens_client *client)
{
    int res;
    lens_notify_t notif;

    res = lens_conn_wait_for_notif(
            client->conn,
            &notif);
    if(res) {
        return res;
    }

    return _lens_client_handle_notif(
            client,
            notif);
}

struct paint_matte *
lens_client_matte(
        struct lens_client *client)
{
    return lens_conn_matte(client->conn);
}

int
lens_client_send_input(
        struct lens_client *client,
        struct input_event *evt)
{
    return lens_conn_send_input(
            client->conn,
            evt);
}
int
lens_client_try_send_input(
        struct lens_client *client,
        struct input_event *evt)
{
    return lens_conn_try_send_input(
            client->conn,
            evt);
}

