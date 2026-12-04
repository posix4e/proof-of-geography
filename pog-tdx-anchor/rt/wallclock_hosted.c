#include <stdint.h>
#include <time.h>

uint64_t silo_pog_unix_time(void) {
    time_t now = time(NULL);
    return now > 0 ? (uint64_t)now : 1795800000ULL;
}
