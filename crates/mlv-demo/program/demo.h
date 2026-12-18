/* What the scenarios of the demo's program share (see main.c). */
#ifndef DEMO_H
#define DEMO_H

#include <stdbool.h>

#include "memlive.h"

/* Waits until the tour asks for the next act. False once the tour is over:
 * the scenario then returns. */
bool next_act(void);

/* The same, for a program that has something else to do meanwhile: waits
 * `ms` milliseconds at most. */
enum asked { NOTHING_YET, NEXT_ACT, THE_END };
enum asked asked_within(int ms);

/* What each scenario runs, in a file of its own. */
void game(void);
void shop(void);
void notebook(void);
void shop_counter(void);
void mailbox(void);
void photo_viewer(void);
void warehouse(void);
void price_list(void);
void web_client(void);

#endif
