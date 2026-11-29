#include <assert.h>
#include <stdio.h>
#include "../../boot/gop-select.h"

typedef struct {
    GopFramebuffer modes[5];
    int current, started, query_error, activation_error;
    unsigned queried, activated;
} Mock;

static int current(void *context, GopFramebuffer *out) {
    Mock *mock = context;
    if (!mock->started) return 0;
    *out = mock->modes[mock->current];
    return 1;
}

static int query(void *context, uint32_t index, GopMode *out) {
    Mock *mock = context;
    mock->queried++;
    if (!mock->started) return GOP_QUERY_NOT_STARTED;
    if ((int)index == mock->query_error) return GOP_QUERY_FAILED;
    *out = mock->modes[index].mode;
    return GOP_QUERY_OK;
}

static int activate(void *context, uint32_t index) {
    Mock *mock = context;
    mock->activated++;
    if ((int)index == mock->activation_error) return 0;
    mock->started = 1;
    mock->current = (int)index;
    return 1;
}

static GopFramebuffer mode(uint32_t format) {
    return (GopFramebuffer){{640, 480, 672, format, 0, 0, 0, 0},
                            0xe0000000, 672 * 480 * 4};
}

static Mock fixture(void) {
    Mock mock = {.current = 0, .started = 1, .query_error = -1, .activation_error = -1};
    for (unsigned i = 0; i < 5; ++i) mock.modes[i] = mode(1);
    return mock;
}

static int select_mode(Mock *mock, GopFramebuffer *out) {
    GopAccess access = {mock, 5, current, query, activate};
    return gop_select(&access, out);
}

typedef struct { Mock *instance; unsigned lookups; } Handle;
typedef struct {
    void *listed[8], *pool[8];
    size_t count;
    unsigned enumerated, released;
    int enum_error, null_pool, free_error;
} Firmware;

static void *lookup(void *context, void *handle) {
    (void)context;
    assert(handle);
    Handle *entry = handle;
    ++entry->lookups;
    return entry->instance;
}

static int describe(void *instance, GopAccess *out) {
    *out = (GopAccess){instance, 5, current, query, activate};
    return 1;
}

static int enumerate(void *context, size_t *count, void ***buffer) {
    Firmware *fw = context;
    ++fw->enumerated;
    if (fw->enum_error) return 0;
    *count = fw->count;
    *buffer = fw->null_pool ? NULL : fw->pool;
    for (size_t i = 0; i < 8; ++i) fw->pool[i] = fw->listed[i];
    return 1;
}

static int release(void *context, void **buffer) {
    Firmware *fw = context;
    assert(buffer == fw->pool && fw->released == 0);
    ++fw->released;
    return !fw->free_error;
}

static GopDiscoveryResult select_output(Firmware *fw, Handle *preferred, GopFramebuffer *out) {
    GopDiscovery access = {fw, lookup, describe, enumerate, release};
    return gop_discover(&access, preferred, out);
}

static void multiple_outputs(void) {
    Mock primary = fixture(), alternate = fixture(), last = fixture();
    Handle a = {&primary, 0}, b = {&alternate, 0}, c = {&last, 0}, alias = {&primary, 0};
    alternate.modes[0].base += 0x200000;
    Firmware fw = {.listed = {&b, &a, &c}, .count = 3};
    GopFramebuffer out = {0};
    assert(select_output(&fw, &a, &out) == GOP_SELECTED && out.base == primary.modes[0].base);
    assert(a.lookups == 1 && !b.lookups && !c.lookups && !fw.enumerated && !fw.released);
    assert(!primary.queried && !primary.activated);

    // A valid current mode elsewhere is preferable to changing the console.
    primary.modes[0] = mode(3);
    fw = (Firmware){.listed = {NULL, &a, &alias, &b, &b, &c}, .count = 6};
    assert(select_output(&fw, &a, &out) == GOP_SELECTED && out.base == alternate.modes[0].base);
    assert(a.lookups == 2 && alias.lookups == 1 && b.lookups == 1 && !c.lookups);
    assert(!primary.activated && !alternate.activated && !last.activated);
    assert(fw.enumerated == 1 && fw.released == 1);

    // When no current mode works, try to recover the preferred instance
    // before switching modes on other outputs, irrespective of list order.
    alternate.modes[0] = mode(3);
    last.modes[0] = mode(3);
    fw = (Firmware){.listed = {&b, &c, &a}, .count = 3};
    assert(select_output(&fw, &a, &out) == GOP_SELECTED && primary.current == 1);
    assert(primary.activated == 1 && !alternate.activated && !last.activated && fw.released == 1);

    // No active console handle. The first instance cannot be activated;
    // neither repeated handles nor alias instances may repeat its attempt.
    primary = fixture(); alternate = fixture(); last = fixture();
    for (unsigned i = 0; i < 5; ++i) primary.modes[i] = mode(3);
    primary.modes[1] = mode(1);
    primary.activation_error = 1;
    alternate.modes[0] = mode(3);
    alternate.modes[1].base += 0x400000;
    last.modes[0] = mode(3);
    a.lookups = b.lookups = c.lookups = alias.lookups = 0;
    Handle failed = {NULL, 0};
    fw = (Firmware){.listed = {NULL, &failed, &a, &a, &alias, &b, &c}, .count = 7};
    assert(select_output(&fw, NULL, &out) == GOP_SELECTED && out.base == alternate.modes[1].base);
    assert(failed.lookups == 1 && a.lookups == 1 && alias.lookups == 1 && b.lookups == 1 && c.lookups == 1);
    assert(primary.queried == 5 && primary.activated == 1 && alternate.activated == 1 && !last.activated);
    assert(fw.released == 1);

    // ConsoleOutHandle can represent text output without any GOP protocol.
    fw = (Firmware){.listed = {&failed, &b}, .count = 2};
    assert(select_output(&fw, &failed, &out) == GOP_SELECTED && fw.released == 1);
    assert(failed.lookups == 2 && alternate.activated == 1);
}

static void discovery_errors(void) {
    Mock bad = fixture();
    for (unsigned i = 0; i < 5; ++i) bad.modes[i] = mode(3);
    Handle a = {&bad, 0};
    GopFramebuffer out = {.base = 123};
    Firmware fw = {.listed = {&a}, .count = 1};
    assert(select_output(&fw, NULL, &out) == GOP_UNAVAILABLE && out.base == 123 && fw.released == 1);
    assert(!bad.activated);

    fw = (Firmware){.enum_error = 1};
    assert(select_output(&fw, NULL, &out) == GOP_ENUMERATION_FAILED && !fw.released && out.base == 123);
    fw = (Firmware){.count = 1, .null_pool = 1};
    assert(select_output(&fw, NULL, &out) == GOP_ENUMERATION_FAILED && !fw.released && out.base == 123);
    fw = (Firmware){0};
    assert(select_output(&fw, NULL, &out) == GOP_ENUMERATION_FAILED && fw.released == 1 && out.base == 123);
    fw = (Firmware){.count = SIZE_MAX};
    assert(select_output(&fw, NULL, &out) == GOP_ENUMERATION_FAILED && fw.released == 1 && out.base == 123);

    // A valid selection must not escape if the owned pool could not be freed.
    bad = fixture();
    fw = (Firmware){.listed = {&a}, .count = 1, .free_error = 1};
    assert(select_output(&fw, NULL, &out) == GOP_RELEASE_FAILED && fw.released == 1 && out.base == 123);
    assert(!bad.activated);

    // Failed enumeration does not invalidate an already resolved console.
    bad.modes[0] = mode(3);
    fw = (Firmware){.enum_error = 1};
    assert(select_output(&fw, &a, &out) == GOP_SELECTED && bad.current == 1 && !fw.released);
}

int main(void) {
    multiple_outputs();
    discovery_errors();
    GopFramebuffer out = {0};
    Mock mock = fixture();
    assert(select_mode(&mock, &out) && out.mode.format == 1);
    assert(mock.queried == 0 && mock.activated == 0);

    mock = fixture();
    mock.modes[0] = mode(3); // BLT-only current mode
    mock.query_error = 1;
    mock.activation_error = 2;
    mock.modes[3].size = 1; // SetMode succeeds but actual framebuffer is invalid
    mock.modes[4].mode = (GopMode){800, 600, 800, 2, 0xff, 0xff00, 0xff0000, 0xff000000};
    mock.modes[4].size = 800 * 600 * 4;
    assert(select_mode(&mock, &out));
    assert(mock.current == 4 && mock.queried == 5 && mock.activated == 3);
    assert(out.mode.format == 0 && out.mode.width == 800);

    mock = fixture();
    mock.started = 0;
    mock.modes[0] = mode(3);
    assert(select_mode(&mock, &out) && mock.current == 1);
    assert(mock.activated == 2);

    mock = fixture();
    for (unsigned i = 0; i < 5; ++i) mock.modes[i] = mode(3);
    out.base = 123;
    assert(!select_mode(&mock, &out) && out.base == 123);
    assert(mock.activated == 0);

    GopFramebuffer fb = mode(0);
    fb.mode.stride = 639;
    assert(!gop_framebuffer_valid(&fb));
    fb = mode(0); fb.mode.height = 63;
    assert(!gop_framebuffer_valid(&fb));
    fb = mode(0); fb.base = 1;
    assert(!gop_framebuffer_valid(&fb));
    fb = mode(0); fb.base |= 1;
    assert(!gop_framebuffer_valid(&fb));
    fb = mode(0); fb.size--;
    assert(!gop_framebuffer_valid(&fb));
    fb = mode(0); fb.base = (UINT64_C(1) << 47) - fb.size;
    assert(gop_framebuffer_valid(&fb));
    fb.base += 4;
    assert(!gop_framebuffer_valid(&fb));
    fb = mode(0); fb.mode.stride = fb.mode.height = UINT32_MAX; fb.size = UINT64_MAX;
    assert(!gop_framebuffer_valid(&fb));
    fb = mode(2); fb.mode.red = 0xff0000; fb.mode.green = 0xff00; fb.mode.blue = 0xff;
    assert(gop_framebuffer_valid(&fb) && fb.mode.format == 1);
    fb = mode(2); fb.mode.red = 0xf800; fb.mode.green = 0x7e0; fb.mode.blue = 0x1f;
    assert(!gop_framebuffer_valid(&fb));
    puts("GOP selection and framebuffer validation: OK");
}
