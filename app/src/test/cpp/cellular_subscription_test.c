/* Offline catalog/selection runner. No capture, vendor library, or device access. */
#include "subscription_selection.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void ids(const uint16_t *values, size_t count) {
    for (size_t i = 0; i < count; ++i) printf("%s%u", i ? "," : "", (unsigned)values[i]);
}

static void check_catalog(void) {
    assert(cellular_subscription_find(0) == NULL);
    assert(cellular_subscription_find_code(NULL, 0) == NULL);
    assert(cellular_subscription_find_code("unknown_backend", 0) == NULL);
    assert(cellular_subscription_find_legacy(NULL) == NULL);
    assert(cellular_subscription_find_legacy("unknown_alias") == NULL);
    for (size_t i = 0; i < CELLULAR_SUBSCRIPTION_SOURCE_COUNT; ++i) {
        const struct cellular_subscription_source *source = &cellular_subscription_sources[i];
        assert(source->numeric_source_id && source->backend_index < CELLULAR_SUBSCRIPTION_BACKEND_COUNT);
        if (i) assert(cellular_subscription_sources[i - 1].numeric_source_id < source->numeric_source_id);
        assert(cellular_subscription_find(source->numeric_source_id) == source);
        assert(cellular_subscription_find_code(cellular_subscription_backends[source->backend_index].id, source->code) == source);
    }
    char digest[65];
    for (size_t i = 0; i < 32; ++i) snprintf(digest + i * 2, 3, "%02x", (unsigned)cellular_subscription_catalog_sha256[i]);
    assert(!strcmp(digest, cellular_subscription_catalog_sha256_hex));
    assert(!strcmp(digest, CELLULAR_SUBSCRIPTION_CATALOG_SHA256));
    struct cellular_subscription_request request;
    assert(cellular_subscription_resolve(NULL, 1, NULL, 0, &request) == CELLULAR_SELECTION_INVALID_ARGUMENT);
    assert(cellular_subscription_resolve(NULL, 0, NULL, 0, NULL) == CELLULAR_SELECTION_INVALID_ARGUMENT);
}

static void dump(void) {
    printf("META\t%u\t%u\t%u\t%u\t%u\t%u\t%u\t%u\t%s\n",
        CELLULAR_SUBSCRIPTION_CATALOG_VERSION, CELLULAR_SUBSCRIPTION_SOURCE_COUNT, CELLULAR_SUBSCRIPTION_MAX_SOURCES,
        CELLULAR_SUBSCRIPTION_MAX_RECORD_BYTES, CELLULAR_SUBSCRIPTION_MAX_IPC_FRAME_BYTES,
        CELLULAR_SUBSCRIPTION_QUEUE_MAX_RECORDS, CELLULAR_SUBSCRIPTION_QUEUE_MAX_BYTES,
        CELLULAR_SUBSCRIPTION_CAPTURE_MAX_SECONDS, cellular_subscription_catalog_sha256_hex);
    for (size_t i = 0; i < CELLULAR_SUBSCRIPTION_SOURCE_COUNT; ++i) {
        const struct cellular_subscription_source *source = &cellular_subscription_sources[i];
        const struct cellular_subscription_backend *backend = &cellular_subscription_backends[source->backend_index];
        printf("SRC\t%u\t%s\t%s\t0x%04X\t%u\t%s\t%u\t%u\t%u\t%u\t%u\t%u\t%u\t%u\t%s\t%s\t%s\t%s\t%s\t",
            (unsigned)source->numeric_source_id, source->subscription_id, source->name, (unsigned)source->code,
            (unsigned)source->equipment_group, backend->id, (unsigned)backend->processor_mask, (unsigned)backend->processor_index,
            (unsigned)source->rate_class, (unsigned)source->requestable, (unsigned)source->catalogued,
            (unsigned)source->source_resolved, (unsigned)source->parser_implemented, (unsigned)source->content_kind_mask,
            source->rat, source->layer, source->direction, source->parser_id, source->evidence_state);
        ids(cellular_subscription_dependencies + source->dependency_offset, source->dependency_count);
        printf("\n");
    }
    for (size_t i = 0; i < CELLULAR_SUBSCRIPTION_LEGACY_COUNT; ++i) {
        const struct cellular_subscription_legacy_selection *legacy = &cellular_subscription_legacy_selections[i];
        assert(cellular_subscription_find_legacy(legacy->id) == legacy);
        printf("LEGACY\t%s\t", legacy->id);
        ids(cellular_subscription_legacy_source_ids + legacy->source_offset, legacy->source_count);
        printf("\n");
    }
    printf("RETIRED\t");
    ids(cellular_subscription_retired_source_ids, CELLULAR_SUBSCRIPTION_RETIRED_COUNT);
    printf("\n");
}

static int resolve_stream(void) {
    unsigned selected_count, available_count;
    while (scanf("%u%u", &selected_count, &available_count) == 2) {
        if (selected_count > 257 || available_count > 257) return 2;
        uint16_t selected[257], available[257];
        for (unsigned i = 0, id; i < selected_count; ++i) {
            if (scanf("%u", &id) != 1 || id > 65535) return 2;
            selected[i] = (uint16_t)id;
        }
        for (unsigned i = 0, id; i < available_count; ++i) {
            if (scanf("%u", &id) != 1 || id > 65535) return 2;
            available[i] = (uint16_t)id;
        }
        struct cellular_subscription_request request;
        memset(&request, 0xa5, sizeof(request));
        enum cellular_subscription_selection_status status = cellular_subscription_resolve(
            selected, selected_count, available, available_count, &request);
        if (status == CELLULAR_SELECTION_OK) {
            assert(request.catalog_version == CELLULAR_SUBSCRIPTION_CATALOG_VERSION);
            assert(!memcmp(request.catalog_sha256, cellular_subscription_catalog_sha256, 32));
        } else {
            const unsigned char *bytes = (const unsigned char *)&request;
            for (size_t i = 0; i < sizeof(request); ++i) assert(bytes[i] == 0);
        }
        printf("R\t%u\t", (unsigned)status);
        ids(request.selected_ids, request.selected_count); printf("\t");
        ids(request.dependency_ids, request.dependency_count); printf("\t");
        ids(request.requested_ids, request.requested_count); printf("\t");
        ids(request.available_ids, request.available_count); printf("\n");
    }
    return 0;
}

int main(int argc, char **argv) {
    check_catalog();
    if (argc == 2 && !strcmp(argv[1], "resolve")) return resolve_stream();
    dump();
    return 0;
}
