#include "efi.h"

typedef struct {
    uint16_t year;
    uint8_t month, day, hour, minute, second, pad1;
    uint32_t nanosecond;
    int16_t timezone;
    uint8_t daylight, pad2;
} EfiTime;

typedef struct {
    uint8_t header[24];
    Status (EFIAPI *get_time)(EfiTime *time, void *capabilities);
} RuntimeServices;

_Static_assert(offsetof(RuntimeServices, get_time) == 24, "x64 EFI RuntimeServices GetTime");

/* Howard Hinnant's civil-to-days algorithm */
static int64_t days_from_civil(int64_t y, uint32_t m, uint32_t d) {
    y -= (m <= 2);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    uint64_t yoe = (uint64_t)(y - era * 400);
    uint64_t doy = (153 * (m + (m > 2 ? (uint32_t)-3 : 9)) + 2) / 5 + d - 1;
    uint64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

uint64_t silo_pog_unix_time(void) {
    const uint64_t fallback = 1795800000ULL;
    if (!efi_system_table || !efi_system_table->runtime) return fallback;
    RuntimeServices *rt = (RuntimeServices *)efi_system_table->runtime;
    EfiTime t = {0};
    if (rt->get_time(&t, NULL) != 0) return fallback;
    if (t.year < 2024 || t.month < 1 || t.month > 12 || t.day < 1 || t.day > 31) return fallback;
    int64_t days = days_from_civil((int64_t)t.year, t.month, t.day);
    int64_t secs = days * 86400LL + (int64_t)t.hour * 3600LL + (int64_t)t.minute * 60LL + (int64_t)t.second;
    if (secs < 0) return fallback;
    return (uint64_t)secs;
}
