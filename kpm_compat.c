/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Runtime symbol bridge for GCC built-ins in KernelPatch modules
 */

#include <stddef.h>

void *kf_memset(void *s, int c, size_t n);
void *kf_memcpy(void *d, const void *s, size_t n);
void *kf_memmove(void *d, const void *s, size_t n);

void *memset(void *s, int c, size_t n)
{
    return kf_memset(s, c, n);
}

void *memcpy(void *d, const void *s, size_t n)
{
    return kf_memcpy(d, s, n);
}

void *memmove(void *d, const void *s, size_t n)
{
    return kf_memmove(d, s, n);
}
