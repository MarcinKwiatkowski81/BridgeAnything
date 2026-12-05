#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

extern "C" int clock_gettime(clockid_t clock, timespec* value) noexcept {
    const auto result = static_cast<int>(syscall(SYS_clock_gettime, clock, value));
    if (result == 0 && clock == CLOCK_MONOTONIC) {
        value->tv_sec = value->tv_sec * 100 + value->tv_nsec / 10000000;
        value->tv_nsec = (value->tv_nsec % 10000000) * 100;
    }
    return result;
}
