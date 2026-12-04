#ifndef AGENTOS_GOP_SELECT_H
#define AGENTOS_GOP_SELECT_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t width, height, stride, format;
    uint32_t red, green, blue, reserved;
} GopMode;

typedef struct {
    GopMode mode;
    uint64_t base, size;
} GopFramebuffer;

// A query may require SetMode first on an unstarted GOP implementation.
enum { GOP_QUERY_FAILED, GOP_QUERY_OK, GOP_QUERY_NOT_STARTED };

typedef struct {
    void *context;
    uint32_t count;
    int (*current)(void *, GopFramebuffer *);
    int (*query)(void *, uint32_t, GopMode *);
    int (*activate)(void *, uint32_t);
} GopAccess;

// Normalize canonical PixelBitMask modes to the existing boot ABI's RGB/BGR
// layouts. BLT-only and other bit layouts cannot be written by this console.
static int gop_layout(GopMode *mode) {
    if (mode->width < 200 || mode->height < 64 || mode->stride < mode->width)
        return 0;
    if (mode->format <= 1) return 1;
    if (mode->format != 2 || mode->green != 0xff00u ||
        (mode->reserved & 0xffffffu)) return 0;
    if (mode->red == 0xffu && mode->blue == 0xff0000u) mode->format = 0;
    else if (mode->red == 0xff0000u && mode->blue == 0xffu) mode->format = 1;
    else return 0;
    return 1;
}

static int gop_framebuffer_valid(GopFramebuffer *fb) {
    if (!gop_layout(&fb->mode)) return 0;
    uint64_t pixels = (uint64_t)fb->mode.stride * fb->mode.height;
    // The current kernel handoff maps the framebuffer in the low canonical
    // identity range. Validate the entire visible area, not just its base.
    const uint64_t limit = UINT64_C(1) << 47;
    return fb->base >= 4096 && !(fb->base & 3) && fb->base < limit &&
           pixels <= fb->size / 4 && pixels <= (limit - fb->base) / 4;
}

// Preserve a usable firmware-selected mode. Otherwise try the advertised
// modes in firmware order, validating the actual framebuffer after SetMode.
// A failed query or activation does not prevent trying the remaining modes.
static int gop_select(const GopAccess *access, GopFramebuffer *out) {
    GopFramebuffer fb;
    if (access->current(access->context, &fb) && gop_framebuffer_valid(&fb)) {
        *out = fb;
        return 1;
    }
    for (uint32_t index = 0; index < access->count; ++index) {
        GopMode mode;
        int result = access->query(access->context, index, &mode);
        if (result != GOP_QUERY_NOT_STARTED &&
            (result != GOP_QUERY_OK || !gop_layout(&mode))) continue;
        if (access->activate(access->context, index) &&
            access->current(access->context, &fb) && gop_framebuffer_valid(&fb)) {
            *out = fb;
            return 1;
        }
    }
    return 0;
}

// The handle list is caller-owned writable pool memory on successful
// enumeration. No ownership is transferred on failure. A protocol lookup
// returns an existing instance, never connects a controller.
typedef struct {
    void *context;
    void *(*lookup)(void *, void *);
    int (*describe)(void *, GopAccess *);
    int (*enumerate)(void *, size_t *, void ***);
    int (*release)(void *, void **);
} GopDiscovery;

typedef enum {
    GOP_SELECTED, GOP_UNAVAILABLE, GOP_ENUMERATION_FAILED, GOP_RELEASE_FAILED
} GopDiscoveryResult;

static int gop_instance(const GopDiscovery *discovery, void *instance,
                        int current_only, GopFramebuffer *out) {
    GopAccess access;
    if (!instance || !discovery->describe(instance, &access)) return 0;
    if (current_only) access.count = 0;
    return gop_select(&access, out);
}

static int gop_contains(void *const *list, size_t count, void *value) {
    for (size_t i = 0; i < count; ++i)
        if (list[i] == value) return 1;
    return 0;
}

// Prefer the current console's GOP, then any other usable current mode.
// Only when none is usable attempt mode changes, console first. Distinct
// handles may alias one protocol; compact the pool in place to avoid both
// repeat activation and additional allocation. Publish only after cleanup.
static GopDiscoveryResult gop_discover(const GopDiscovery *discovery,
                                       void *preferred, GopFramebuffer *out) {
    GopFramebuffer selected;
    void *primary = preferred ? discovery->lookup(discovery->context, preferred) : NULL;
    if (gop_instance(discovery, primary, 1, &selected)) {
        *out = selected;
        return GOP_SELECTED;
    }
    size_t count = 0;
    void **handles = NULL;
    if (!discovery->enumerate(discovery->context, &count, &handles)) {
        // Enumeration may fail even though the independently opened console
        // is usable after a mode change. Do not read failed-call outputs.
        if (gop_instance(discovery, primary, 0, &selected)) {
            *out = selected;
            return GOP_SELECTED;
        }
        return GOP_ENUMERATION_FAILED;
    }
    GopDiscoveryResult result = GOP_ENUMERATION_FAILED;
    if (handles && count && count <= SIZE_MAX / sizeof(*handles) &&
        (uintptr_t)handles % _Alignof(void *) == 0 &&
        (uintptr_t)handles <= UINTPTR_MAX - count * sizeof(*handles)) {
        size_t unique = 0;
        for (size_t i = 0; i < count; ++i) {
            void *handle = handles[i];
            if (handle && handle != preferred && !gop_contains(handles, unique, handle))
                handles[unique++] = handle;
        }
        size_t instances = 0;
        result = GOP_UNAVAILABLE;
        for (size_t i = 0; i < unique; ++i) {
            void *instance = discovery->lookup(discovery->context, handles[i]);
            if (!instance || instance == primary || gop_contains(handles, instances, instance))
                continue;
            handles[instances++] = instance;
            if (gop_instance(discovery, instance, 1, &selected)) {
                result = GOP_SELECTED;
                break;
            }
        }
        if (result != GOP_SELECTED) {
            if (gop_instance(discovery, primary, 0, &selected)) result = GOP_SELECTED;
            else for (size_t i = 0; i < instances; ++i) {
                if (gop_instance(discovery, handles[i], 0, &selected)) {
                    result = GOP_SELECTED;
                    break;
                }
            }
        }
    }
    if (handles && !discovery->release(discovery->context, handles)) return GOP_RELEASE_FAILED;
    if (result == GOP_SELECTED) *out = selected;
    return result;
}
#endif
