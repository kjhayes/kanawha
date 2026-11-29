
#include <stdio.h>
#include <stdlib.h>

_Noreturn void
abort(void)
{
#define RETURN(i) fprintf(stderr, "Frame[%d] %p\n", (int)i, __builtin_return_address(i));

    RETURN(0)
    RETURN(1)
    RETURN(2)
    RETURN(3)
    RETURN(4)
    RETURN(5)
    RETURN(6)
    RETURN(7)
    RETURN(8)
    RETURN(9)
    RETURN(10)
    RETURN(11)
    RETURN(12)
    RETURN(13)
    RETURN(14)
    RETURN(15)

    fprintf(stderr, "abort()\n");
    exit(EXIT_FAILURE);
}
