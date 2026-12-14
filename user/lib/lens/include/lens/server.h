#ifndef __KANAWHA__LENS_SERVER_H__
#define __KANAWHA__LENS_SERVER_H__

#include <kanawha/gfx.h>
#include <kanawha/input.h>
#include <paint/matte.h>

struct lens_client;

struct lens_client *
lens_accept_client(
        unsigned long num_layers,
        struct gfx_layout *layers);
int
lens_close_client(
        struct lens_client *client);

int
lens_client_poll(
        struct lens_client *client);
int
lens_client_wait(
        struct lens_client *client);

struct paint_matte *
lens_client_matte(
        struct lens_client *client);

int
lens_client_send_input(
        struct lens_client *client,
        struct input_event *evt);
int
lens_client_try_send_input(
        struct lens_client *client,
        struct input_event *evt);

#endif
