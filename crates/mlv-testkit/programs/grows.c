/* A program that always allocates and leaks nothing, for the tests of leak
 * scans in tests/leak_scan.rs: a list that grows at its head by a node a
 * millisecond, as the chains of a hash table do. It ends after five minutes: a
 * test that fails leaves it behind. */
#include <stdlib.h>
#include <unistd.h>

struct node {
    struct node *next;
    char data[48];
};

static struct node *first;

int main(void) {
    alarm(300);
    for (;;) {
        struct node *n = malloc(sizeof *n);
        if (!n) return 1;
        n->next = first;
        first = n;
        usleep(1000);
    }
}
