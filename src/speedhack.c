#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include <pthread.h>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/mman.h>
#include <link.h>
#include <elf.h>

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static double g_speed = 1.0;
static struct timespec g_last_real = {0, 0};
static struct timespec g_virtual = {0, 0};
static int g_initialized = 0;

static int (*real_clock_gettime)(clockid_t, struct timespec *) = NULL;
static int (*real_gettimeofday)(struct timeval *, struct timezone *) = NULL;

static void ensure_real_funcs(void) {
    if (!real_clock_gettime) {
        real_clock_gettime = (int (*)(clockid_t, struct timespec *))dlsym(RTLD_NEXT, "clock_gettime");
        if (!real_clock_gettime) {
            void *libc = dlopen("libc.so", RTLD_NOW);
            if (libc) real_clock_gettime = (int (*)(clockid_t, struct timespec *))dlsym(libc, "clock_gettime");
        }
    }
    if (!real_gettimeofday) {
        real_gettimeofday = (int (*)(struct timeval *, struct timezone *))dlsym(RTLD_NEXT, "gettimeofday");
        if (!real_gettimeofday) {
            void *libc = dlopen("libc.so", RTLD_NOW);
            if (libc) real_gettimeofday = (int (*)(struct timeval *, struct timezone *))dlsym(libc, "gettimeofday");
        }
    }
}

__attribute__((visibility("default")))
int fake_clock_gettime(clockid_t clk_id, struct timespec *tp) {
    ensure_real_funcs();
    if (!tp || !real_clock_gettime) return -1;

    // Only scale monotonic and realtime clocks commonly used for physics/animation
    if (clk_id != CLOCK_MONOTONIC && clk_id != CLOCK_MONOTONIC_RAW && clk_id != CLOCK_REALTIME) {
        return real_clock_gettime(clk_id, tp);
    }

    pthread_mutex_lock(&g_lock);

    struct timespec now;
    if (real_clock_gettime(clk_id, &now) != 0) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }

    if (!g_initialized) {
        g_last_real = now;
        g_virtual = now;
        g_initialized = 1;
        *tp = g_virtual;
        pthread_mutex_unlock(&g_lock);
        return 0;
    }

    double delta = (double)(now.tv_sec - g_last_real.tv_sec) +
                   (double)(now.tv_nsec - g_last_real.tv_nsec) / 1e9;
    if (delta < 0.0) delta = 0.0;

    double v_delta = delta * g_speed;
    int64_t add_sec = (int64_t)v_delta;
    int64_t add_nsec = (int64_t)((v_delta - (double)add_sec) * 1e9);

    g_virtual.tv_sec += add_sec;
    g_virtual.tv_nsec += add_nsec;
    while (g_virtual.tv_nsec >= 1000000000L) {
        g_virtual.tv_sec++;
        g_virtual.tv_nsec -= 1000000000L;
    }
    while (g_virtual.tv_nsec < 0) {
        g_virtual.tv_sec--;
        g_virtual.tv_nsec += 1000000000L;
    }

    g_last_real = now;
    *tp = g_virtual;

    pthread_mutex_unlock(&g_lock);
    return 0;
}

__attribute__((visibility("default")))
int fake_gettimeofday(struct timeval *tv, struct timezone *tz) {
    ensure_real_funcs();
    if (!tv) return -1;

    struct timespec ts;
    if (fake_clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        if (real_gettimeofday) return real_gettimeofday(tv, tz);
        return -1;
    }

    tv->tv_sec = ts.tv_sec;
    tv->tv_usec = ts.tv_nsec / 1000;
    return 0;
}

__attribute__((visibility("default")))
void speedhack_set(double factor) {
    ensure_real_funcs();
    if (factor <= 0.0) factor = 0.001;

    pthread_mutex_lock(&g_lock);
    if (g_initialized && real_clock_gettime) {
        struct timespec now;
        if (real_clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
            double delta = (double)(now.tv_sec - g_last_real.tv_sec) +
                           (double)(now.tv_nsec - g_last_real.tv_nsec) / 1e9;
            if (delta > 0.0) {
                double v_delta = delta * g_speed;
                int64_t add_sec = (int64_t)v_delta;
                int64_t add_nsec = (int64_t)((v_delta - (double)add_sec) * 1e9);
                g_virtual.tv_sec += add_sec;
                g_virtual.tv_nsec += add_nsec;
                while (g_virtual.tv_nsec >= 1000000000L) {
                    g_virtual.tv_sec++;
                    g_virtual.tv_nsec -= 1000000000L;
                }
            }
            g_last_real = now;
        }
    }
    g_speed = factor;
    pthread_mutex_unlock(&g_lock);
}

__attribute__((visibility("default")))
double speedhack_get(void) {
    pthread_mutex_lock(&g_lock);
    double s = g_speed;
    pthread_mutex_unlock(&g_lock);
    return s;
}

__attribute__((visibility("default")))
void speedhack_reset(void) {
    speedhack_set(1.0);
}

// Redirect GOT entries in loaded modules
static int patch_got_callback(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    (void)data;
    if (!info->dlpi_name || !info->dlpi_name[0]) return 0;
    // Skip libc and our own speedhack library
    if (strstr(info->dlpi_name, "libc.so") || strstr(info->dlpi_name, "speedhack")) return 0;

    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_DYNAMIC && ph->p_type != PT_LOAD) continue;
        if (!(ph->p_flags & PF_W)) continue; // Only writable data sections (.data / .got)

        uintptr_t seg_start = info->dlpi_addr + ph->p_vaddr;
        size_t seg_len = ph->p_memsz;

        // Scan 8-byte aligned slots in writable segment for pointers to real_clock_gettime
        for (size_t off = 0; off + 8 <= seg_len; off += 8) {
            uintptr_t *slot = (uintptr_t *)(seg_start + off);
            if (*slot == (uintptr_t)real_clock_gettime) {
                *slot = (uintptr_t)fake_clock_gettime;
            } else if (*slot == (uintptr_t)real_gettimeofday) {
                *slot = (uintptr_t)fake_gettimeofday;
            }
        }
    }
    return 0;
}

__attribute__((visibility("default")))
int speedhack_install(void) {
    ensure_real_funcs();
    if (!real_clock_gettime) return -1;
    dl_iterate_phdr(patch_got_callback, NULL);
    return 0;
}

__attribute__((constructor))
static void speedhack_init(void) {
    ensure_real_funcs();
    speedhack_install();
}
