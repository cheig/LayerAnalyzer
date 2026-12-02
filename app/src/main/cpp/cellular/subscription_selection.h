#ifndef LAYANALYZER_SUBSCRIPTION_SELECTION_H
#define LAYANALYZER_SUBSCRIPTION_SELECTION_H
#include <stddef.h>
#include <subscription_catalog.generated.h>

#ifdef __cplusplus
extern "C" {
#endif

enum cellular_subscription_selection_status {
    CELLULAR_SELECTION_OK,
    CELLULAR_SELECTION_EMPTY,
    CELLULAR_SELECTION_TOO_MANY,
    CELLULAR_SELECTION_DUPLICATE,
    CELLULAR_SELECTION_UNKNOWN_SOURCE,
    CELLULAR_SELECTION_NOT_REQUESTABLE,
    CELLULAR_SELECTION_UNAVAILABLE,
    CELLULAR_SELECTION_INVALID_ARGUMENT
};

struct cellular_subscription_request {
    uint32_t catalog_version;
    uint8_t catalog_sha256[32];
    uint16_t selected_count, dependency_count, requested_count, available_count;
    uint16_t selected_ids[CELLULAR_SUBSCRIPTION_MAX_SOURCES];
    uint16_t dependency_ids[CELLULAR_SUBSCRIPTION_MAX_SOURCES];
    uint16_t requested_ids[CELLULAR_SUBSCRIPTION_MAX_SOURCES];
    uint16_t available_ids[CELLULAR_SUBSCRIPTION_MAX_SOURCES];
};

const struct cellular_subscription_source *cellular_subscription_find(uint16_t numeric_source_id);
const struct cellular_subscription_source *cellular_subscription_find_code(const char *backend_id, uint16_t code);
const struct cellular_subscription_legacy_selection *cellular_subscription_find_legacy(const char *legacy_id);

/* Inputs are fixed source IDs, never arbitrary log codes. Output is zeroed on any failure. */
enum cellular_subscription_selection_status cellular_subscription_resolve(
    const uint16_t *selected_ids, size_t selected_count,
    const uint16_t *available_ids, size_t available_count,
    struct cellular_subscription_request *request);

#ifdef __cplusplus
}
#endif
#endif
