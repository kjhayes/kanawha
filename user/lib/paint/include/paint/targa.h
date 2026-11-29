#ifndef __PAINT__TARGA_H__
#define __PAINT__TARGA_H__

#include <stdio.h>
#include <paint/image.h>

struct targa_image;

struct targa_image *
targa_load_path(const char *path);
struct targa_image *
targa_load_file(FILE *file);

int
targa_image_destroy(
        struct targa_image *);

struct paint_image *
targa_copy_to_paint(
        struct targa_image *);

#endif
