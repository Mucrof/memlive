/* A password that is wiped, and a copy of it that is not. */
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "demo.h"

enum { LENGTH = 64, REQUEST = 512 };

/* "correct horse battery", each letter one further on in the alphabet: the text
 * itself would be found in the program's file too. */
static const char typed[] = "dpssfdu!ipstf!cbuufsz";

static char *password;

static void ask_password(void) {
    password = calloc(LENGTH, 1);
    for (size_t i = 0; i < sizeof typed - 1; i++) password[i] = (char)(typed[i] - 1);
}

/* Freed memory keeps what was written to it. */
static void send_login(void) {
    char *request = malloc(REQUEST);
    snprintf(request, REQUEST, "POST /login user=alice&password=%s", password);
    free(request);
}

static void wipe_password(void) {
    explicit_bzero(password, LENGTH);
    free(password);
    password = NULL;
}

void web_client(void) {
    ask_password();
    send_login();
    MLV_MARK("alice logged in");
    if (!next_act()) return;
    wipe_password();
    MLV_MARK("the password is wiped");
    while (next_act()) {}
}
