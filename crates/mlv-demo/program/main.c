/* The program that the scenarios of `memlive demo` run: each does one thing
 * worth watching, an act at a time.
 *
 * The tour holds the other end of the program's input. A byte there asks for
 * the next act, and the end of it ends the program: none stays behind when
 * memlive is killed. Each act ends with a mark (MLV_MARK), from which the tour
 * knows that it is done; the first says that the program is ready.
 *
 * A signal to end (SIGTERM, when the user leaves the scenario) ends it by the
 * same way, a return from main, rather than at once: memlive then looks for
 * leaks as it exits. */
#define _GNU_SOURCE
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "demo.h"

static volatile sig_atomic_t told_to_end;

static void on_term(int signal) {
    told_to_end = signal;
}

enum asked asked_within(int ms) {
    struct pollfd input = {.fd = STDIN_FILENO, .events = POLLIN};
    struct timespec most = {.tv_sec = ms / 1000, .tv_nsec = ms % 1000 * 1000000L};
    sigset_t none;
    char act;
    /* SIGTERM is let in only here: one that comes between the look at the
     * flag and the wait would otherwise not end the wait. */
    sigemptyset(&none);
    int ready = ppoll(&input, 1, ms < 0 ? NULL : &most, &none);
    if (told_to_end || ready < 0) return THE_END;
    if (ready == 0) return NOTHING_YET;
    return read(STDIN_FILENO, &act, 1) == 1 ? NEXT_ACT : THE_END;
}

bool next_act(void) {
    return asked_within(-1) == NEXT_ACT;
}

int main(int argc, char **argv) {
    /* By the names of `memlive demo NAME`, which the program's file has too. */
    static const struct {
        const char *name;
        void (*run)(void);
    } scenarios[] = {
        {"map", game},
        {"leak", shop},
        {"rewind", notebook},
        {"use-after-free", shop_counter},
        {"fragmentation", mailbox},
        {"threshold", photo_viewer},
        {"arenas", warehouse},
        {"fork", price_list},
        {"secret", web_client},
    };
    struct sigaction action = {.sa_handler = on_term};
    sigset_t term;
    sigemptyset(&term);
    sigaddset(&term, SIGTERM);
    sigprocmask(SIG_BLOCK, &term, NULL);
    sigaction(SIGTERM, &action, NULL);

    const char *name = argc > 0 ? basename(argv[0]) : "";
    for (size_t i = 0; i < sizeof scenarios / sizeof *scenarios; i++) {
        if (strcmp(name, scenarios[i].name) == 0) {
            scenarios[i].run();
            return 0;
        }
    }
    return 2;
}
