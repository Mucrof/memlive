/* A program built with debug information whose linker removes the one
 * function nothing calls (each function in a section of its own, and
 * --gc-sections), for mlv-trace's tests of the names it gives the frames of
 * a stack. It is only read, never run.
 *
 * The linker writes 0 for the address of the code it removes, so the debug
 * information of never_called says it starts at address 0. Its range then
 * covers the start of the file: the ELF header, and the first functions,
 * such as _start, which has no debug information of its own. Its 64 KiB of
 * filler make it reach past _start wherever the linker puts it. */
#include <stdio.h>

long never_called(long n) {
    __asm__ volatile(".skip 65536");
    return n + 1;
}

int main(void) {
    puts("removed-code: nothing calls never_called");
    return 0;
}
