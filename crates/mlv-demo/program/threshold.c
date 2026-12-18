/* A large block that gets memory of its own, until the first one is freed. */
#include <stdlib.h>
#include <string.h>

#include "demo.h"

enum { THUMBNAILS = 8, THUMBNAIL = 100 << 10, PHOTO = 2 << 20 };

static char *thumbnails[THUMBNAILS], *photo;

static void load_thumbnails(void) {
    for (int i = 0; i < THUMBNAILS; i++) {
        thumbnails[i] = malloc(THUMBNAIL);
        memset(thumbnails[i], 't', THUMBNAIL);
    }
}

static void load_photo(void) {
    photo = malloc(PHOTO);
    memset(photo, 'p', PHOTO);
}

static void close_photo(void) {
    free(photo);
    photo = NULL;
}

void photo_viewer(void) {
    load_thumbnails();
    load_photo();
    MLV_MARK("a photo open");
    if (!next_act()) return;
    close_photo();
    MLV_MARK("the photo closed");
    if (!next_act()) return;
    load_photo();
    MLV_MARK("the photo open again");
    while (next_act()) {}
}
