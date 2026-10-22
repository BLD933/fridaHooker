/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * genhook.c — General-purpose KPM function hooker.
 *
 * Hooks any function in any process using the KernelPatch framework's
 * native hook_wrapN API. Captures arguments and return values on every hit.
 *
 * Build: requires -fno-jump-tables (see Makefile).
 *
 * ctl0 commands:
 *   hook <hex_addr> <nargs>  — install hook, returns slot ID
 *   unhook <id>              — remove hook
 *   list                     — dump all slots
 *   read <id>                — dump last captured args
 *   clear <id>               — reset hit counter
 *   status                   — module status
 */

#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <log.h>
#include <kputils.h>
#include <kpmalloc.h>
#include <linux/printk.h>
#include <linux/uaccess.h>
#include <linux/string.h>

KPM_NAME("genhook");
KPM_VERSION("0.1.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("bld");
KPM_DESCRIPTION("General-purpose KPM function hooker");

#define MAX_HOOKS 16
#define MAX_ARGS 12

/* ---- minimal string utilities (framework doesn't provide these) ---- */

static inline int k_strcmp(const char *s1, const char *s2)
{
    while (*s1 && (*s1 == *s2)) { s1++; s2++; }
    return *(const unsigned char *)s1 - *(const unsigned char *)s2;
}

static inline int k_strncmp(const char *s1, const char *s2, int n)
{
    while (n && *s1 && (*s1 == *s2)) { s1++; s2++; n--; }
    return n ? *(const unsigned char *)s1 - *(const unsigned char *)s2 : 0;
}

static inline int k_strlen(const char *s)
{
    int n = 0;
    while (s[n]) n++;
    return n;
}

static inline void k_strncpy(char *dst, const char *src, int n)
{
    while (n-- > 0 && *src) *dst++ = *src++;
    *dst = '\0';
}

static inline void k_strncat(char *dst, const char *src, int max_len)
{
    int dlen = k_strlen(dst);
    int i = 0;
    while (dlen + i < max_len - 1 && src[i]) {
        dst[dlen + i] = src[i];
        i++;
    }
    dst[dlen + i] = '\0';
}

static inline void *k_memset(void *s, int c, int n)
{
    unsigned char *p = s;
    while (n--) *p++ = (unsigned char)c;
    return s;
}

static inline void *k_memcpy(void *dst, const void *src, int n)
{
    unsigned char *d = dst;
    const unsigned char *s = src;
    while (n--) *d++ = *s++;
    return dst;
}

static inline long k_parse_num(const char *s)
{
    /* parse decimal or 0x-prefixed hex */
    int neg = 0;
    long val = 0;
    if (*s == '-') { neg = 1; s++; }
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
        while (*s) {
            char c = *s;
            if (c >= '0' && c <= '9') val = val * 16 + (c - '0');
            else if (c >= 'a' && c <= 'f') val = val * 16 + (c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') val = val * 16 + (c - 'A' + 10);
            else break;
            s++;
        }
    } else {
        while (*s >= '0' && *s <= '9') {
            val = val * 10 + (*s - '0');
            s++;
        }
    }
    return neg ? -val : val;
}

static inline uint64_t k_strtoull_hex(const char *s)
{
    uint64_t val = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    while (*s) {
        char c = *s;
        if (c >= '0' && c <= '9') val = val * 16 + (c - '0');
        else if (c >= 'a' && c <= 'f') val = val * 16 + (c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') val = val * 16 + (c - 'A' + 10);
        else break;
        s++;
    }
    return val;
}

static inline void k_utoa_hex(uint64_t val, char *buf)
{
    char tmp[32];
    int i = 0, j = 0;
    if (!val) { buf[0] = '0'; buf[1] = '\0'; return; }
    while (val) {
        tmp[i++] = "0123456789abcdef"[val & 0xf];
        val >>= 4;
    }
    while (i) buf[j++] = tmp[--i];
    buf[j] = '\0';
}

static inline void k_ltoa(long val, char *buf)
{
    char tmp[32];
    int i = 0, j = 0, neg = 0;
    unsigned long uval;
    if (val < 0) { neg = 1; uval = (unsigned long)(-(val + 1)) + 1UL; }
    else { uval = (unsigned long)val; }
    if (!uval) { buf[0] = '0'; buf[1] = '\0'; return; }
    while (uval) { tmp[i++] = '0' + (int)(uval % 10); uval /= 10; }
    if (neg) buf[j++] = '-';
    while (i) buf[j++] = tmp[--i];
    buf[j] = '\0';
}

/* ---- hook slot ---- */

struct hook_slot {
    void *func_addr;
    int nargs;
    int hits;
    int active;
    uint64_t last_args[MAX_ARGS];
    uint64_t last_ret;
    void *before_fn;
    void *after_fn;
};

static struct hook_slot g_slots[MAX_HOOKS];
static int g_initialized = 0;

/* ---- callbacks ---- */

static void genhook_before(hook_fargs12_t *fargs, void *udata)
{
    struct hook_slot *slot = (struct hook_slot *)udata;
    if (!slot || !slot->active) return;

    slot->hits++;

    /* capture args */
    uint64_t *args = fargs->args;
    for (int i = 0; i < slot->nargs && i < MAX_ARGS; i++) {
        slot->last_args[i] = args[i];
    }

    /* log first hit */
    if (slot->hits == 1) {
        char addr_buf[32];
        k_utoa_hex((uint64_t)(uintptr_t)slot->func_addr, addr_buf);
        logkfi("genhook: first hit on %s nargs=%d arg0=0x%llx arg1=0x%llx\n",
               addr_buf, slot->nargs,
               (unsigned long long)slot->last_args[0],
               (unsigned long long)slot->last_args[1]);
    }
}

static void genhook_after(hook_fargs12_t *fargs, void *udata)
{
    struct hook_slot *slot = (struct hook_slot *)udata;
    if (!slot || !slot->active) return;

    slot->last_ret = fargs->ret;
}

/* ---- ctl0 ---- */

static long genhook_ctl0(const char *args, char *__user out_msg, int outlen)
{
    char resp[512];
    int n = 0;

    if (!g_initialized) {
        k_memset(g_slots, 0, sizeof(g_slots));
        g_initialized = 1;
    }

    if (!k_strncmp(args, "hook ", 5)) {
        /* hook <hex_addr> <nargs> */
        const char *p = args + 5;
        uint64_t addr = k_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        int nargs = (int)k_parse_num(p);
        if (nargs < 0) nargs = 0;
        if (nargs > MAX_ARGS) nargs = MAX_ARGS;

        /* find free slot */
        int slot_id = -1;
        for (int i = 0; i < MAX_HOOKS; i++) {
            if (!g_slots[i].active) { slot_id = i; break; }
        }
        if (slot_id < 0) {
            k_strncpy(resp, "ERR: no free slots\n", sizeof(resp));
            goto send;
        }

        struct hook_slot *slot = &g_slots[slot_id];
        slot->func_addr = (void *)(uintptr_t)addr;
        slot->nargs = nargs;
        slot->hits = 0;
        slot->active = 1;
        slot->before_fn = (void *)genhook_before;
        slot->after_fn = (void *)genhook_after;

        hook_err_t err;
        switch (nargs) {
        case 0:  err = hook_wrap0(slot->func_addr, (hook_chain0_callback)genhook_before, (hook_chain0_callback)genhook_after, slot); break;
        case 1:  err = hook_wrap1(slot->func_addr, (hook_chain1_callback)genhook_before, (hook_chain1_callback)genhook_after, slot); break;
        case 2:  err = hook_wrap2(slot->func_addr, (hook_chain2_callback)genhook_before, (hook_chain2_callback)genhook_after, slot); break;
        case 3:  err = hook_wrap3(slot->func_addr, (hook_chain3_callback)genhook_before, (hook_chain3_callback)genhook_after, slot); break;
        case 4:  err = hook_wrap4(slot->func_addr, (hook_chain4_callback)genhook_before, (hook_chain4_callback)genhook_after, slot); break;
        case 5:  err = hook_wrap5(slot->func_addr, (hook_chain5_callback)genhook_before, (hook_chain5_callback)genhook_after, slot); break;
        case 6:  err = hook_wrap6(slot->func_addr, (hook_chain6_callback)genhook_before, (hook_chain6_callback)genhook_after, slot); break;
        case 7:  err = hook_wrap7(slot->func_addr, (hook_chain7_callback)genhook_before, (hook_chain7_callback)genhook_after, slot); break;
        case 8:  err = hook_wrap8(slot->func_addr, (hook_chain8_callback)genhook_before, (hook_chain8_callback)genhook_after, slot); break;
        case 9:  err = hook_wrap9(slot->func_addr, (hook_chain9_callback)genhook_before, (hook_chain9_callback)genhook_after, slot); break;
        case 10: err = hook_wrap10(slot->func_addr, (hook_chain10_callback)genhook_before, (hook_chain10_callback)genhook_after, slot); break;
        case 11: err = hook_wrap11(slot->func_addr, (hook_chain11_callback)genhook_before, (hook_chain11_callback)genhook_after, slot); break;
        case 12: err = hook_wrap12(slot->func_addr, (hook_chain12_callback)genhook_before, (hook_chain12_callback)genhook_after, slot); break;
        default: err = HOOK_BAD_ADDRESS; break;
        }

        if (err != HOOK_NO_ERR) {
            slot->active = 0;
            char err_buf[16];
            k_ltoa((long)err, err_buf);
            k_strncpy(resp, "ERR: hook_wrap failed err=", sizeof(resp));
            k_strncat(resp, err_buf, sizeof(resp));
            k_strncat(resp, "\n", sizeof(resp));
        } else {
            char id_buf[16], addr_buf[32];
            k_ltoa((long)slot_id, id_buf);
            k_utoa_hex(addr, addr_buf);
            k_strncpy(resp, "OK: slot=", sizeof(resp));
            k_strncat(resp, id_buf, sizeof(resp));
            k_strncat(resp, " addr=", sizeof(resp));
            k_strncat(resp, addr_buf, sizeof(resp));
            k_strncat(resp, " nargs=", sizeof(resp));
            char nargs_buf[16];
            k_ltoa((long)nargs, nargs_buf);
            k_strncat(resp, nargs_buf, sizeof(resp));
            k_strncat(resp, "\n", sizeof(resp));
        }

    } else if (!k_strncmp(args, "unhook ", 7)) {
        /* unhook <id> */
        int id = (int)k_parse_num(args + 7);
        if (id < 0 || id >= MAX_HOOKS || !g_slots[id].active) {
            k_strncpy(resp, "ERR: invalid slot\n", sizeof(resp));
            goto send;
        }
        struct hook_slot *slot = &g_slots[id];
        hook_unwrap(slot->func_addr, slot->before_fn, slot->after_fn);
        slot->active = 0;
        k_strncpy(resp, "OK: unhooked\n", sizeof(resp));

    } else if (!k_strncmp(args, "list", 4)) {
        /* list all slots — build into a local buffer first, then copy once.
         * k_strncat with sizeof(resp) as the limit does NOT stop at the
         * actual string end; it keeps appending past resp's content into
         * adjacent stack memory. */
        char listbuf[1024];
        listbuf[0] = '\0';
        int total = 0;
        for (int i = 0; i < MAX_HOOKS; i++) {
            if (!g_slots[i].active) continue;
            char id_buf[16], addr_buf[32], hits_buf[16], nargs_buf[16];
            k_ltoa((long)i, id_buf);
            k_utoa_hex((uint64_t)(uintptr_t)g_slots[i].func_addr, addr_buf);
            k_ltoa((long)g_slots[i].hits, hits_buf);
            k_ltoa((long)g_slots[i].nargs, nargs_buf);
            k_strncat(listbuf, "slot=", sizeof(listbuf));
            k_strncat(listbuf, id_buf, sizeof(listbuf));
            k_strncat(listbuf, " addr=", sizeof(listbuf));
            k_strncat(listbuf, addr_buf, sizeof(listbuf));
            k_strncat(listbuf, " nargs=", sizeof(listbuf));
            k_strncat(listbuf, nargs_buf, sizeof(listbuf));
            k_strncat(listbuf, " hits=", sizeof(listbuf));
            k_strncat(listbuf, hits_buf, sizeof(listbuf));
            k_strncat(listbuf, "\n", sizeof(listbuf));
            total++;
        }
        if (total == 0) {
            k_strncpy(resp, "(no active hooks)\n", sizeof(resp));
        } else {
            k_strncpy(resp, listbuf, sizeof(resp) - 1);
            resp[sizeof(resp) - 1] = '\0';
        }

    } else if (!k_strncmp(args, "read ", 5)) {
        /* read <id> — same overflow risk as list; use a local buffer */
        int id = (int)k_parse_num(args + 5);
        if (id < 0 || id >= MAX_HOOKS || !g_slots[id].active) {
            k_strncpy(resp, "ERR: invalid slot\n", sizeof(resp));
            goto send;
        }
        struct hook_slot *slot = &g_slots[id];
        char readbuf[1024];
        readbuf[0] = '\0';
        for (int i = 0; i < slot->nargs && i < MAX_ARGS; i++) {
            char idx_buf[16], val_buf[32];
            k_ltoa((long)i, idx_buf);
            k_utoa_hex(slot->last_args[i], val_buf);
            k_strncat(readbuf, "arg", sizeof(readbuf));
            k_strncat(readbuf, idx_buf, sizeof(readbuf));
            k_strncat(readbuf, "=0x", sizeof(readbuf));
            k_strncat(readbuf, val_buf, sizeof(readbuf));
            k_strncat(readbuf, "\n", sizeof(readbuf));
        }
        char ret_buf[32];
        k_utoa_hex(slot->last_ret, ret_buf);
        k_strncat(readbuf, "ret=0x", sizeof(readbuf));
        k_strncat(readbuf, ret_buf, sizeof(readbuf));
        k_strncat(readbuf, "\n", sizeof(readbuf));
        k_strncpy(resp, readbuf, sizeof(resp) - 1);
        resp[sizeof(resp) - 1] = '\0';

    } else if (!k_strncmp(args, "clear ", 6)) {
        /* clear <id> */
        int id = (int)k_parse_num(args + 6);
        if (id < 0 || id >= MAX_HOOKS || !g_slots[id].active) {
            k_strncpy(resp, "ERR: invalid slot\n", sizeof(resp));
            goto send;
        }
        g_slots[id].hits = 0;
        k_strncpy(resp, "OK: cleared\n", sizeof(resp));

    } else if (!k_strncmp(args, "status", 6)) {
        int active = 0;
        for (int i = 0; i < MAX_HOOKS; i++) {
            if (g_slots[i].active) active++;
        }
        char active_buf[16];
        k_ltoa((long)active, active_buf);
        k_strncpy(resp, "genhook: ", sizeof(resp));
        k_strncat(resp, active_buf, sizeof(resp));
        k_strncat(resp, "/", sizeof(resp));
        char total_buf[16];
        k_ltoa((long)MAX_HOOKS, total_buf);
        k_strncat(resp, total_buf, sizeof(resp));
        k_strncat(resp, " hooks active\n", sizeof(resp));

    } else {
        k_strncpy(resp, "ERR: unknown cmd. Use: hook/unhook/list/read/clear/status\n", sizeof(resp));
    }

send:
    n = k_strlen(resp);
    if (n > outlen - 1) n = outlen - 1;
    /* copy n+1 to include the null terminator; never write to __user directly */
    compat_copy_to_user(out_msg, resp, n + 1);
    return 0;
}

/* ---- lifecycle ---- */

static long genhook_init(const char *args, const char *event, void *__user reserved)
{
    k_memset(g_slots, 0, sizeof(g_slots));
    g_initialized = 1;
    logkfi("genhook: initialized (max %d hooks, max %d args)\n", MAX_HOOKS, MAX_ARGS);
    return 0;
}

static long genhook_exit(void *__user reserved)
{
    for (int i = 0; i < MAX_HOOKS; i++) {
        if (g_slots[i].active) {
            hook_unwrap(g_slots[i].func_addr, g_slots[i].before_fn, g_slots[i].after_fn);
            g_slots[i].active = 0;
        }
    }
    logkfi("genhook: exited, all hooks removed\n");
    return 0;
}

KPM_INIT(genhook_init);
KPM_CTL0(genhook_ctl0);
KPM_EXIT(genhook_exit);
