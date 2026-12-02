#include "subscription_selection.h"
#include <string.h>

_Static_assert(CELLULAR_SUBSCRIPTION_SOURCE_COUNT <= CELLULAR_SUBSCRIPTION_MAX_SOURCES, "catalog exceeds selection capacity");
_Static_assert(CELLULAR_SUBSCRIPTION_MAX_SOURCES <= 256, "selection capacity exceeds frozen bound");

const struct cellular_subscription_source *cellular_subscription_find(uint16_t id) {
    size_t low = 0, high = CELLULAR_SUBSCRIPTION_SOURCE_COUNT;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        const struct cellular_subscription_source *source = &cellular_subscription_sources[middle];
        if (source->numeric_source_id == id) return source;
        if (source->numeric_source_id < id) low = middle + 1;
        else high = middle;
    }
    return NULL;
}

const struct cellular_subscription_source *cellular_subscription_find_code(const char *backend, uint16_t code) {
    if (!backend) return NULL;
    for (size_t i = 0; i < CELLULAR_SUBSCRIPTION_SOURCE_COUNT; ++i) {
        const struct cellular_subscription_source *source = &cellular_subscription_sources[i];
        if (source->code == code && !strcmp(cellular_subscription_backends[source->backend_index].id, backend)) return source;
    }
    return NULL;
}

const struct cellular_subscription_legacy_selection *cellular_subscription_find_legacy(const char *id) {
    if (!id) return NULL;
    for (size_t i = 0; i < CELLULAR_SUBSCRIPTION_LEGACY_COUNT; ++i) {
        if (!strcmp(cellular_subscription_legacy_selections[i].id, id)) return &cellular_subscription_legacy_selections[i];
    }
    return NULL;
}

enum cellular_subscription_selection_status cellular_subscription_resolve(
    const uint16_t *selected_ids, size_t selected_count,
    const uint16_t *available_ids, size_t available_count,
    struct cellular_subscription_request *request) {
    if (!request) return CELLULAR_SELECTION_INVALID_ARGUMENT;
    memset(request, 0, sizeof(*request));
    if (selected_count > CELLULAR_SUBSCRIPTION_MAX_SOURCES || available_count > CELLULAR_SUBSCRIPTION_MAX_SOURCES)
        return CELLULAR_SELECTION_TOO_MANY;
    if ((!selected_ids && selected_count) || (!available_ids && available_count)) return CELLULAR_SELECTION_INVALID_ARGUMENT;
    if (!selected_count) return CELLULAR_SELECTION_EMPTY;

    uint8_t selected[CELLULAR_SUBSCRIPTION_MAX_SOURCES] = {0};
    uint8_t available[CELLULAR_SUBSCRIPTION_MAX_SOURCES] = {0};
    uint8_t required[CELLULAR_SUBSCRIPTION_MAX_SOURCES] = {0};
    uint16_t pending[CELLULAR_SUBSCRIPTION_MAX_SOURCES];
    size_t pending_count = 0;
    for (size_t i = 0; i < available_count; ++i) {
        const struct cellular_subscription_source *source = cellular_subscription_find(available_ids[i]);
        if (!source) return CELLULAR_SELECTION_UNKNOWN_SOURCE;
        if (!source->requestable) return CELLULAR_SELECTION_NOT_REQUESTABLE;
        size_t index = (size_t)(source - cellular_subscription_sources);
        if (available[index]) return CELLULAR_SELECTION_DUPLICATE;
        available[index] = 1;
    }
    for (size_t i = 0; i < selected_count; ++i) {
        const struct cellular_subscription_source *source = cellular_subscription_find(selected_ids[i]);
        if (!source) return CELLULAR_SELECTION_UNKNOWN_SOURCE;
        if (!source->requestable) return CELLULAR_SELECTION_NOT_REQUESTABLE;
        size_t index = (size_t)(source - cellular_subscription_sources);
        if (selected[index]) return CELLULAR_SELECTION_DUPLICATE;
        selected[index] = required[index] = 1;
        pending[pending_count++] = (uint16_t)index;
    }
    // Each source enters this bounded work list once, including shared/transitive dependencies.
    for (size_t next = 0; next < pending_count; ++next) {
        const struct cellular_subscription_source *source = &cellular_subscription_sources[pending[next]];
        for (size_t i = 0; i < source->dependency_count; ++i) {
            uint16_t id = cellular_subscription_dependencies[source->dependency_offset + i];
            const struct cellular_subscription_source *dependency = cellular_subscription_find(id);
            if (!dependency) return CELLULAR_SELECTION_UNKNOWN_SOURCE;
            size_t index = (size_t)(dependency - cellular_subscription_sources);
            if (!required[index]) {
                required[index] = 1;
                pending[pending_count++] = (uint16_t)index;
            }
        }
    }
    struct cellular_subscription_request snapshot = {0};
    snapshot.catalog_version = CELLULAR_SUBSCRIPTION_CATALOG_VERSION;
    memcpy(snapshot.catalog_sha256, cellular_subscription_catalog_sha256, sizeof(snapshot.catalog_sha256));
    for (size_t i = 0; i < CELLULAR_SUBSCRIPTION_SOURCE_COUNT; ++i) {
        const struct cellular_subscription_source *source = &cellular_subscription_sources[i];
        if (required[i]) {
            if (!source->requestable) return CELLULAR_SELECTION_NOT_REQUESTABLE;
            if (!available[i]) return CELLULAR_SELECTION_UNAVAILABLE;
            snapshot.requested_ids[snapshot.requested_count++] = source->numeric_source_id;
            if (selected[i]) snapshot.selected_ids[snapshot.selected_count++] = source->numeric_source_id;
            else snapshot.dependency_ids[snapshot.dependency_count++] = source->numeric_source_id;
        }
        if (available[i]) snapshot.available_ids[snapshot.available_count++] = source->numeric_source_id;
    }
    *request = snapshot;
    return CELLULAR_SELECTION_OK;
}
