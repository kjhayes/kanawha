
#include <lens/conn.h>
#include <kanawha/gfx.h>
#include <kanawha/input.h>
#include <paint/matte.h>
#include <sock/conn.h>
#include <sock/socket.h>
#include <sock/msgbuf.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <semaphore.h>

// 4 GiB is the maximum amount virtual memory we
// will allow for a single window's framebuffer
#define LENS_MAX_FRAMEBUFFER_LENGTH (0x100000000)

// 4KB to save the mode info
#define LENS_MAX_MODEBUFFER_LENGTH (0x1000)
#define LENS_MAX_MODE_LAYERS ((0x1000-32) / sizeof(struct gfx_layout))

#define LENS_INPUT_MSGBUF_SLOTS 0x80
#define LENS_SERVER_MSGBUF_SLOTS 0x80
#define LENS_WINDOW_MSGBUF_SLOTS 0x80

#define LENS_CONN_CTRL_BUFFER_INDEX (0)
#define LENS_CONN_MODE_BUFFER_INDEX (1)
#define LENS_CONN_FRAME_BUFFER_INDEX (2)
#define LENS_CONN_INPUT_BUFFER_INDEX (3)
#define LENS_CONN_SERVER_MAILBOX_BUFFER_INDEX (4)
#define LENS_CONN_WINDOW_MAILBOX_BUFFER_INDEX (5)

struct lens_ctrl {
    volatile enum {
        LENS_CONN_STATUS_UNINIT = 0,
        LENS_CONN_STATUS_INITIALIZING,
        LENS_CONN_STATUS_INIT,
    } status;
};

struct lens_mode {
    unsigned long framelen;
    unsigned int layer_count;
    struct gfx_layout layers[LENS_MAX_MODE_LAYERS];
};
_Static_assert(sizeof(struct lens_mode) < LENS_MAX_MODEBUFFER_LENGTH,
               "sizeof(struct lens_mode) >= LENS_MAX_MODEBUFFER_LENGTH!");

extern struct sock_socket *lens_socket;

struct lens_conn {
    struct sock_conn *conn;

    struct sock_buffer *ctrl_buffer;
    struct lens_ctrl *ctrl;

    struct sock_buffer *mode_buffer;
    struct lens_mode *mode;

    struct sock_buffer *frame_buffer;
    struct paint_matte *matte;

    struct sock_msgbuf *input_buffer;

    struct sock_msgbuf *server_mailbox;
    struct sock_msgbuf *window_mailbox;
};

static inline struct lens_conn *
lens_conn_alloc(void)
{
    struct lens_conn *conn;
    conn = malloc(sizeof(*conn));
    if(conn == NULL) {
        return NULL;
    }
    memset(conn, 0, sizeof(*conn));
    return conn;
}

static inline int
lens_conn_free(
        struct lens_conn *conn)
{
    free(conn);
    return 0;
}

static inline int
lens_conn_unload_ctrl_buffer(
        struct lens_conn *conn)
{
    if(conn->ctrl_buffer != NULL) {
        sock_close_buffer(conn->ctrl_buffer);
    }
    conn->ctrl_buffer = NULL;
    conn->ctrl = NULL;
    return 0;
}
static inline int
lens_conn_load_ctrl_buffer(
        struct lens_conn *conn)
{
    if(conn->ctrl_buffer != NULL) {
        lens_conn_unload_ctrl_buffer(conn);
    }
    conn->ctrl_buffer =
        sock_open_buffer(
                conn->conn,
                LENS_CONN_CTRL_BUFFER_INDEX);
    if(conn->ctrl_buffer == NULL) {
        return -ENOMEM;
    }
    conn->ctrl =
        sock_buffer_view(
                conn->ctrl_buffer);
    if(conn->ctrl == NULL) {
        sock_close_buffer(conn->ctrl_buffer);
        return -EINVAL;
    }
    return 0;
}

static inline int
lens_conn_unload_mode_buffer(
        struct lens_conn *conn)
{
    if(conn->mode_buffer != NULL) {
        sock_close_buffer(conn->mode_buffer);
    }
    conn->mode_buffer = NULL;
    conn->mode = NULL;
    return 0;
}

static inline int
lens_conn_load_mode_buffer(
        struct lens_conn *conn)
{
    if(conn->mode_buffer != NULL) {
        lens_conn_unload_mode_buffer(conn);
    }
    conn->mode_buffer =
        sock_open_buffer(
                conn->conn,
                LENS_CONN_MODE_BUFFER_INDEX);
    if(conn->mode_buffer == NULL) {
        return -ENOMEM;
    }
    conn->mode = sock_buffer_view(conn->mode_buffer);
    if(conn->mode == NULL) {
        sock_close_buffer(conn->mode_buffer);
        conn->mode_buffer = NULL;
        return -EINVAL;
    }
    return 0;
}

static inline int
lens_conn_unload_matte(
        struct lens_conn *conn)
{
    if(conn->matte) {
        paint_matte_destroy(conn->matte);
        conn->matte = NULL;
    }
    return 0;
}
static inline int
lens_conn_load_matte(
        struct lens_conn *conn)
{
    int res;
    if(conn->matte) {
        res = lens_conn_unload_matte(conn);
        if(res) {
            return res;
        }
    }

    if(conn->mode_buffer == NULL || conn->mode == NULL) {
        return -EINVAL;
    }
    if(conn->frame_buffer == NULL) {
        return -EINVAL;
    }

    unsigned int layer_count = conn->mode->layer_count;
    unsigned long framelen = conn->mode->framelen;

    res = sock_buffer_resize(
            conn->frame_buffer,
            framelen);
    if(res) {
        return res;
    }

    struct paint_matte *matte =
        paint_matte_create(
            sock_buffer_view(conn->frame_buffer),
            sock_buffer_length(conn->frame_buffer));
    if(matte == NULL) {
        return -ENOMEM;
    }

    for(unsigned int i = 0; i < layer_count; i++) {
        res = paint_matte_add_layer(
                matte,
                &conn->mode->layers[i]);
        if(res) {
            paint_matte_destroy(matte);
            return res;
        }
    }

    conn->matte = matte;
    return 0;
}

int
lens_conn_reload_matte(
        struct lens_conn *conn)
{
    int res;
    res = lens_conn_unload_matte(conn);
    if(res) {
        return res;
    }
    res = lens_conn_load_matte(conn);
    if(res) {
        return res;
    }
    return 0;
}

static inline int
lens_conn_unload_frame_buffer(
        struct lens_conn *conn)
{
    if(conn->matte) {
        lens_conn_unload_matte(conn);
    }
    if(conn->frame_buffer != NULL) {
        sock_close_buffer(conn->frame_buffer);
    }
    conn->frame_buffer = NULL;
    return 0;
}
static inline int
lens_conn_load_frame_buffer(
        struct lens_conn *conn)
{
    if(conn->frame_buffer != NULL) {
        lens_conn_unload_frame_buffer(conn);
    }
    conn->frame_buffer =
        sock_open_buffer(
                conn->conn,
                LENS_CONN_FRAME_BUFFER_INDEX);
    if(conn->frame_buffer == NULL) {
        return -ENOMEM;
    }
    return 0;
}

static inline int
lens_conn_unload_mailboxes(
        struct lens_conn *conn)
{
    if(conn->server_mailbox != NULL) {
        sock_close_msgbuf(conn->server_mailbox);
        conn->server_mailbox = NULL;
    }
    if(conn->window_mailbox != NULL) {
        sock_close_msgbuf(conn->window_mailbox);
        conn->window_mailbox = NULL;
    }
    return 0;
}
static inline int
lens_conn_load_mailboxes(
        struct lens_conn *conn)
{
    if(conn->server_mailbox != NULL || conn->window_mailbox != NULL)
    {
        lens_conn_unload_mailboxes(conn);
    }

    conn->server_mailbox =
        sock_open_msgbuf(
                conn->conn,
                LENS_CONN_SERVER_MAILBOX_BUFFER_INDEX,
                sizeof(struct input_event));
    if(conn->server_mailbox == NULL) {
        return -ENOMEM;
    }
    conn->window_mailbox =
        sock_open_msgbuf(
                conn->conn,
                LENS_CONN_WINDOW_MAILBOX_BUFFER_INDEX,
                sizeof(struct input_event));
    if(conn->window_mailbox == NULL) {
        sock_close_msgbuf(conn->server_mailbox);
        conn->server_mailbox = NULL;
        return -ENOMEM;
    }

    return 0;
}

static inline int
lens_conn_unload_input_buffer(
        struct lens_conn *conn)
{
    if(conn->input_buffer != NULL) {
        sock_close_msgbuf(conn->input_buffer);
    }
    conn->input_buffer = NULL;
    return 0;
}
static inline int
lens_conn_load_input_buffer(
        struct lens_conn *conn)
{
    if(conn->input_buffer != NULL) {
        lens_conn_unload_frame_buffer(conn);
    }
    conn->input_buffer =
        sock_open_msgbuf(
                conn->conn,
                LENS_CONN_INPUT_BUFFER_INDEX,
                sizeof(struct input_event));
    if(conn->input_buffer == NULL) {
        return -ENOMEM;
    }
    return 0;
}

static inline int
lens_conn_load_config(
        struct lens_conn *conn)
{
    int res;

    conn->ctrl_buffer = NULL;
    conn->ctrl = NULL;
    res = lens_conn_load_ctrl_buffer(conn);
    if(res) {
        return res;
    }

    conn->mode_buffer = NULL;
    res = lens_conn_load_mode_buffer(conn);
    if(res) {
        lens_conn_unload_ctrl_buffer(conn);
        return res;
    }

    conn->frame_buffer = NULL;
    res = lens_conn_load_frame_buffer(conn);
    if(res) {
        lens_conn_unload_mode_buffer(conn);
        lens_conn_unload_ctrl_buffer(conn);
        return res;
    }

    conn->input_buffer = NULL;
    res = lens_conn_load_input_buffer(conn);
    if(res) {
        lens_conn_unload_frame_buffer(conn);
        lens_conn_unload_mode_buffer(conn);
        lens_conn_unload_ctrl_buffer(conn);
        return res;
    }

    conn->server_mailbox = NULL;
    conn->window_mailbox = NULL;
    res = lens_conn_load_mailboxes(conn);
    if(res) {
        lens_conn_unload_input_buffer(conn);
        lens_conn_unload_frame_buffer(conn);
        lens_conn_unload_mode_buffer(conn);
        lens_conn_unload_ctrl_buffer(conn);
        return res;
    }



    conn->matte = NULL;
    res = lens_conn_load_matte(conn);
    if(res) {
        lens_conn_unload_mailboxes(conn);
        lens_conn_unload_input_buffer(conn);
        lens_conn_unload_frame_buffer(conn);
        lens_conn_unload_mode_buffer(conn);
        lens_conn_unload_ctrl_buffer(conn);
        return res;
    }

    return 0;
}
static inline int
lens_conn_unload_config(
        struct lens_conn *conn)
{
    lens_conn_unload_matte(conn);
    lens_conn_unload_mailboxes(conn);
    lens_conn_unload_input_buffer(conn);
    lens_conn_unload_frame_buffer(conn);
    lens_conn_unload_mode_buffer(conn);
    lens_conn_unload_ctrl_buffer(conn);
    return 0;
}

// Client
struct lens_conn *
lens_conn_accept(void)
{
    int res;

    if(lens_socket == NULL) {
        return NULL;
    }
    struct sock_conn *sock_conn;
    sock_conn = sock_accept(lens_socket);
    if(sock_conn == NULL) {
        return NULL;
    }
    struct lens_conn *conn;
    conn = lens_conn_alloc();
    if(conn == NULL) {
        sock_close_conn(sock_conn);
        return NULL;
    }
    conn->conn = sock_conn;

    res = sock_configure_buffer(
            conn->conn,
            LENS_CONN_CTRL_BUFFER_INDEX,
            sizeof(struct lens_ctrl));
    if(res) {
        sock_close_conn(conn->conn);
        lens_conn_free(conn);
        return NULL;
    }

    res = sock_configure_buffer(
            conn->conn,
            LENS_CONN_MODE_BUFFER_INDEX,
            LENS_MAX_MODEBUFFER_LENGTH);
    if(res) {
        sock_close_conn(conn->conn);
        lens_conn_free(conn);
        return NULL;
    }

    res = sock_configure_buffer(
            conn->conn,
            LENS_CONN_FRAME_BUFFER_INDEX,
            LENS_MAX_FRAMEBUFFER_LENGTH);
    if(res) {
        sock_close_conn(conn->conn);
        lens_conn_free(conn);
        return NULL;
    }

    res = sock_configure_msgbuf(
            conn->conn,
            LENS_CONN_INPUT_BUFFER_INDEX,
            sizeof(struct input_event),
            LENS_SERVER_MSGBUF_SLOTS);
    if(res) {
        sock_close_conn(conn->conn);
        lens_conn_free(conn);
        return NULL;
    }

    res = sock_configure_msgbuf(
            conn->conn,
            LENS_CONN_SERVER_MAILBOX_BUFFER_INDEX,
            sizeof(lens_notify_t),
            LENS_INPUT_MSGBUF_SLOTS);
    if(res) {
        sock_close_conn(conn->conn);
        lens_conn_free(conn);
        return NULL;
    }

    res = sock_configure_msgbuf(
            conn->conn,
            LENS_CONN_WINDOW_MAILBOX_BUFFER_INDEX,
            sizeof(lens_notify_t),
            LENS_WINDOW_MSGBUF_SLOTS);
    if(res) {
        sock_close_conn(conn->conn);
        lens_conn_free(conn);
        return NULL;
    }

    sock_conn_finalize_config(conn->conn);

    res = lens_conn_load_config(conn);
    if(res) {
        sock_close_conn(sock_conn);
        lens_conn_free(conn);
        return NULL;
    }

    conn->ctrl->status = LENS_CONN_STATUS_INITIALIZING;

    return conn;
}

// Window
struct lens_conn *
lens_conn_connect(void)
{
    int res;

    if(lens_socket == NULL) {
        return NULL;
    }
    struct sock_conn *sock_conn;
    sock_conn = sock_connect(lens_socket);
    if(sock_conn == NULL) {
        return NULL;
    }
    struct lens_conn *conn;
    conn = lens_conn_alloc();
    if(conn == NULL) {
        sock_close_conn(sock_conn);
        return NULL;
    }
    conn->conn = sock_conn;

    res = lens_conn_load_config(conn);
    if(res) {
        sock_close_conn(sock_conn);
        lens_conn_free(conn);
        return NULL;
    }

    while(conn->ctrl->status == LENS_CONN_STATUS_UNINIT)
    {
        // Spin waiting for the windowing daemon
    }
    while(conn->ctrl->status == LENS_CONN_STATUS_INITIALIZING)
    {
        // Spiiiiiiiiiiiiiiiinning
    }

    if(conn->ctrl->status != LENS_CONN_STATUS_INIT)
    {
        // An error must have occurred
        lens_conn_close(conn);
        return NULL;
    }

    // Reload the matte as the server may (should) have changed it
    res = lens_conn_reload_matte(conn);
    if(res) {
        lens_conn_close(conn);
        return NULL;
    }

    return conn;
}

int
lens_conn_close(
        struct lens_conn *conn)
{
    if(conn == NULL) {
        return -EINVAL;
    }

    lens_conn_unload_config(conn);

    if(conn->conn) {
        sock_close_conn(conn->conn);
        conn->conn = NULL;
    }

    lens_conn_free(conn);
    return 0;
}

int
lens_conn_finalize_config(
        struct lens_conn *conn)
{
    if(conn == NULL || conn->ctrl == NULL) {
        return -EINVAL;
    }
    conn->ctrl->status = LENS_CONN_STATUS_INIT;
    return 0;
}

int
lens_conn_matte_modeset(
        struct lens_conn *conn,
        unsigned long num_layers,
        struct gfx_layout *layers)
{
    int res;

    if(num_layers > LENS_MAX_MODE_LAYERS) {
        return -EINVAL;
    }

    unsigned long framelen = 0;
    for(unsigned long i = 0; i < num_layers; i++) {
        struct gfx_layout *layer = &layers[i];
        unsigned long curlen = layer->offset;
        curlen += (layer->width * layer->height * layer->stride);
        if(curlen > framelen) {
            framelen = curlen;
        }
    }

    if(framelen <= 0) {
        return -EINVAL;
    }

    struct lens_mode *mode = conn->mode;
    if(mode == NULL) {
        return -EINVAL;
    }

    mode->framelen = framelen;
    mode->layer_count = num_layers;
    memcpy(mode->layers, layers, sizeof(struct gfx_layout) * num_layers);

    res = lens_conn_reload_matte(conn);
    if(res) {
        return res;
    }

    return 0;
}

struct paint_matte *
lens_conn_matte(
        struct lens_conn *conn)
{
    return conn->matte;
}

int
lens_conn_send_input(
        struct lens_conn *conn,
        struct input_event *evt)
{
    struct sock_msgbuf *msgbuf = conn->input_buffer;
    return sock_msgbuf_send(
            msgbuf,
            evt,
            sizeof(*evt));
}
int
lens_conn_try_send_input(
        struct lens_conn *conn,
        struct input_event *evt)
{
    struct sock_msgbuf *msgbuf = conn->input_buffer;
    return sock_msgbuf_try_send(
            msgbuf,
            evt,
            sizeof(*evt));
}
int
lens_conn_recv_input(
        struct lens_conn *conn,
        struct input_event *evt)
{
    struct sock_msgbuf *msgbuf = conn->input_buffer;
    return sock_msgbuf_recv(
            msgbuf,
            evt,
            sizeof(*evt));
}
int
lens_conn_try_recv_input(
        struct lens_conn *conn,
        struct input_event *evt)
{
    struct sock_msgbuf *msgbuf = conn->input_buffer;
    return sock_msgbuf_try_recv(
            msgbuf,
            evt,
            sizeof(*evt));
}

