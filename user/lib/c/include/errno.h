#ifndef __ELK_LIBC__ERRNO_H__
#define __ELK_LIBC__ERRNO_H__

#include <kanawha/errno.h>

extern int *
__elk_errno(void);
#define errno (*__elk_errno())

#endif
