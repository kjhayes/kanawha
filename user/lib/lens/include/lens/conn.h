#ifndef __LENS__CONN_H__
#define __LENS__CONN_H__

struct lens_conn;
struct gfx_layout;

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

#endif
