/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * kFrida: Kernel-level Frida Dynamic Binary Instrumentation Engine
 * Built for KernelPatch (KPM)
 *
 * Provides:
 * - Target process attachment (TGID filtering)
 * - Syscall interception (onEnter / onLeave hooks)
 * - Syscall tampering (argument modification, return value spoofing, skip_origin)
 * - Hardware breakpoint registry (EL0 execution trap)
 * - Kernel-to-userspace event stream ring buffer
 * - 100% self-contained string & parsing routines (no fragile kernel lib dependencies)
 */

#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <log.h>
#include <linux/printk.h>
#include <uapi/asm-generic/unistd.h>
#include <linux/uaccess.h>
#include <syscall.h>
#include <kputils.h>
#include <asm/current.h>
#include <asm/ptrace.h>

/* XOL first-instruction classifier (host-verified: emu_test + fuzz +
 * objdump-oracle property test). Kernel-compatible (stdint.h only). */
#include "kf_emu.h"

KPM_NAME("kfrida");
KPM_VERSION("2.8.6");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("bld");
KPM_DESCRIPTION("Kernel-level Frida userspace hooker");

/* Self-contained string & memory helpers to avoid unresolved kernel symbols */
static inline int k_strlen(const char *s)
{
    int len = 0;
    if (!s) return 0;
    while (s[len]) len++;
    return len;
}

static inline int k_strcmp(const char *s1, const char *s2)
{
    if (!s1 || !s2) return (s1 ? 1 : 0) - (s2 ? 1 : 0);
    while (*s1 && (*s1 == *s2)) {
        s1++;
        s2++;
    }
    return *(const unsigned char *)s1 - *(const unsigned char *)s2;
}

static inline int k_strncmp(const char *s1, const char *s2, int n)
{
    if (!s1 || !s2 || n <= 0) return 0;
    while (n-- && *s1 && (*s1 == *s2)) {
        if (n == 0 || *s1 == '\0') break;
        s1++;
        s2++;
    }
    return n < 0 ? 0 : (*(const unsigned char *)s1 - *(const unsigned char *)s2);
}

static inline void k_strncpy(char *dst, const char *src, int n)
{
    if (!dst || !src || n <= 0) return;
    int i = 0;
    while (i < n - 1 && src[i]) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static inline void k_strncat(char *dst, const char *src, int max_len)
{
    if (!dst || !src) return;
    int dlen = k_strlen(dst);
    int i = 0;
    while (src[i] && (dlen + i < max_len - 1)) {
        dst[dlen + i] = src[i];
        i++;
    }
    dst[dlen + i] = '\0';
}

static inline void *k_memset(void *s, int c, int n)
{
    unsigned char *p = (unsigned char *)s;
    while (n--) *p++ = (unsigned char)c;
    return s;
}

static long k_strtol(const char *s)
{
    long val = 0;
    int sign = 1;
    int ndig = 0;
    while (*s == ' ') s++;
    if (*s == '-') { sign = -1; s++; }
    else if (*s == '+') s++;
    /* Clamp digits: unbounded val*10 overflows signed long (UB).
     * 18 digits always fit; anything longer is clamped, not wrapped. */
    while (*s >= '0' && *s <= '9' && ndig < 18) {
        val = val * 10 + (*s - '0');
        s++;
        ndig++;
    }
    return val * sign;
}

static uint64_t k_strtoull_hex(const char *s)
{
    uint64_t val = 0;
    while (*s == ' ') s++;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    while (1) {
        char c = *s++;
        if (c >= '0' && c <= '9') val = (val << 4) | (c - '0');
        else if (c >= 'a' && c <= 'f') val = (val << 4) | (c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') val = (val << 4) | (c - 'A' + 10);
        else break;
    }
    return val;
}

static void k_ltoa(long val, char *buf)
{
    char tmp[32];
    int i = 0;
    int sign = 0;
    /* #9: -LONG_MIN is UB (wraps); magnitude via unsigned is exact. */
    unsigned long mag;
    if (val < 0) { sign = 1; mag = (unsigned long)(-(val + 1)) + 1UL; }
    else mag = (unsigned long)val;
    if (mag == 0) tmp[i++] = '0';
    while (mag > 0) {
        tmp[i++] = '0' + (mag % 10);
        mag /= 10;
    }
    int j = 0;
    if (sign) buf[j++] = '-';
    while (i > 0) {
        buf[j++] = tmp[--i];
    }
    buf[j] = '\0';
}

static void k_utoa_hex(uint64_t val, char *buf)
{
    char tmp[32];
    int i = 0;
    const char hex_chars[] = "0123456789abcdef";
    if (val == 0) tmp[i++] = '0';
    while (val > 0) {
        tmp[i++] = hex_chars[val & 0xF];
        val >>= 4;
    }
    int j = 0;
    buf[j++] = '0';
    buf[j++] = 'x';
    while (i > 0) {
        buf[j++] = tmp[--i];
    }
    buf[j] = '\0';
}

/* Parse decimal or 0x-hex integer (with optional sign + leading spaces). */
static long k_parse_num(const char *s)
{
    if (!s) return 0;
    while (*s == ' ') s++;
    int neg = 0;
    if (*s == '-') { neg = 1; s++; }
    else if (*s == '+') { s++; }
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        uint64_t v = k_strtoull_hex(s);
        return neg ? -(long)v : (long)v;
    }
    long v = 0;
    int ndig = 0;
    while (*s >= '0' && *s <= '9' && ndig < 18) {
        v = v * 10 + (*s - '0');
        s++;
        ndig++;
    }
    return neg ? -v : v;
}

/* =========================================================================
 * Process Tracking
 * ========================================================================= */
enum pid_type {
    PIDTYPE_PID,
    PIDTYPE_TGID,
    PIDTYPE_PGID,
    PIDTYPE_SID,
    PIDTYPE_MAX,
};

struct pid_namespace;
static pid_t (*__task_pid_nr_ns)(struct task_struct *task, enum pid_type type, struct pid_namespace *ns) = 0;

static pid_t g_target_tgid = 0;
/* v2.7.4: pin the target's mm at attach. Numeric tgids recycle after
 * death; hooking by tgid alone can latch onto an innocent recycled
 * process (its kills/exits skipped -> wedged phone). The mm pointer
 * is fresh per process and cannot collide. */
static void *g_target_mm = 0;
static int reuse_warned = 0;

static inline pid_t get_current_tgid(void)
{
    if (__task_pid_nr_ns) {
        return __task_pid_nr_ns(current, PIDTYPE_TGID, 0);
    }
    return 0;
}

static inline pid_t get_current_pid(void)
{
    if (__task_pid_nr_ns) {
        return __task_pid_nr_ns(current, PIDTYPE_PID, 0);
    }
    return 0;
}

/* =========================================================================
 * Event Ring Buffer
 * ========================================================================= */
#define KFRIDA_EVENT_ENTER 1
#define KFRIDA_EVENT_LEAVE 2
#define KFRIDA_EVENT_FUNC_ENTER 3
#define KFRIDA_EVENT_FUNC_LEAVE 4

#define EVENT_RING_SIZE 512

struct kfrida_event {
    uint32_t type;
    int sc_nr;
    pid_t tgid;
    uint64_t arg0;
    uint64_t arg1;
    long retval;
    /* FUNC hook fields (valid when type is FUNC_ENTER/FUNC_LEAVE) */
    uint64_t func_addr;
    uint64_t fx0;
    uint64_t fx1;
    uint64_t fx2;
    uint64_t fx3;
    uint64_t flr;
    char note[32];
};

static struct kfrida_event g_events[EVENT_RING_SIZE];
static uint32_t g_event_head = 0;
static uint32_t g_event_tail = 0;
/* MPSC hardening: producers CAS-claim exclusive slots; per-slot seq
 * (bumped post-write) + ready flag let the consumer detect a slot
 * rewritten mid-copy and drop it instead of consuming torn data.
 * Overflow still drops oldest (lossy telemetry contract kept). */
static uint32_t g_ev_ready[EVENT_RING_SIZE];
static uint32_t g_ev_seq[EVENT_RING_SIZE];

/* Lock-free index access (GCC exclusive-load/store codegen, no kernel
 * symbols needed). Producers run in syscall AND debug-exception context
 * on any CPU; the consumer runs in CTL context. Producers CAS-claim
 * exclusive slots (no two producers share a slot); per-slot seq +
 * ready let the consumer detect a slot rewritten mid-copy and drop
 * it instead of consuming torn data. Overflow still drops oldest
 * (lossy telemetry contract kept). Indices stay % EVENT_RING_SIZE
 * bounded on all paths: no OOB possible. */
static inline uint32_t kf_ring_head(void)
{
    return __atomic_load_n(&g_event_head, __ATOMIC_ACQUIRE);
}

static inline void kf_ring_set_tail(uint32_t v);

static inline uint32_t kf_ring_tail(void)
{
    return __atomic_load_n(&g_event_tail, __ATOMIC_ACQUIRE);
}

static inline void kf_ring_set_head(uint32_t v)
{
    __atomic_store_n(&g_event_head, v, __ATOMIC_RELEASE);
}

/* Claim an exclusive ring slot (CAS). Returns slot or -1 if the ring
 * stayed full after one oldest-drop. Safe in atomic context (bounded
 * spin, no sleep). */
static int kf_ring_claim(void)
{
    uint32_t head = kf_ring_head();
    for (;;) {
        uint32_t tail = kf_ring_tail();
        uint32_t next = (head + 1) % EVENT_RING_SIZE;
        if (next == tail) {
            __atomic_store_n(&g_ev_ready[tail], 0, __ATOMIC_RELAXED);
            kf_ring_set_tail((tail + 1) % EVENT_RING_SIZE);
            tail = kf_ring_tail();
            next = (head + 1) % EVENT_RING_SIZE;
            if (next == tail)
                return -1;
        }
        if (__atomic_compare_exchange_n(&g_event_head, &head, next, 0,
                                        __ATOMIC_ACQ_REL,
                                        __ATOMIC_RELAXED))
            return (int)head;
    }
}

/* Publish a claimed slot: seq bump (release-ordered after the field
 * writes) then ready. Consumer gates on ready + revalidates seq. */
static inline void kf_ring_publish(int slot)
{
    __atomic_fetch_add(&g_ev_seq[slot], 1, __ATOMIC_ACQ_REL);
    __atomic_store_n(&g_ev_ready[slot], 1, __ATOMIC_RELEASE);
}

static inline void kf_ring_set_tail(uint32_t v)
{
    __atomic_store_n(&g_event_tail, v, __ATOMIC_RELEASE);
}

static void push_event(uint32_t type, int sc_nr, pid_t tgid, uint64_t a0, uint64_t a1, long retval, const char *note)
{
    int slot = kf_ring_claim();
    struct kfrida_event *ev;
    if (slot < 0)
        return;
    ev = &g_events[slot];
    ev->type = type;
    ev->sc_nr = sc_nr;
    ev->tgid = tgid;
    ev->arg0 = a0;
    ev->arg1 = a1;
    ev->retval = retval;
    ev->func_addr = 0;
    ev->fx0 = 0;
    ev->fx1 = 0;
    ev->fx2 = 0;
    ev->fx3 = 0;
    ev->flr = 0;
    if (note) {
        k_strncpy(ev->note, note, sizeof(ev->note));
    } else {
        ev->note[0] = '\0';
    }
    kf_ring_publish(slot);
}

static void push_func_enter(pid_t tgid, uint64_t func_addr, uint64_t x0, uint64_t x1,
                            uint64_t x2, uint64_t x3, uint64_t lr, const char *note)
{
    int slot = kf_ring_claim();
    struct kfrida_event *ev;
    if (slot < 0)
        return;
    ev = &g_events[slot];
    ev->type = KFRIDA_EVENT_FUNC_ENTER;
    ev->sc_nr = 0;
    ev->tgid = tgid;
    ev->arg0 = x0;
    ev->arg1 = x1;
    ev->retval = 0;
    ev->func_addr = func_addr;
    ev->fx0 = x0;
    ev->fx1 = x1;
    ev->fx2 = x2;
    ev->fx3 = x3;
    ev->flr = lr;
    if (note) {
        k_strncpy(ev->note, note, sizeof(ev->note));
    } else {
        ev->note[0] = '\0';
    }
    kf_ring_publish(slot);
}

static void push_func_leave(pid_t tgid, uint64_t func_addr, long retval)
{
    int slot = kf_ring_claim();
    struct kfrida_event *ev;
    if (slot < 0)
        return;
    ev = &g_events[slot];
    ev->type = KFRIDA_EVENT_FUNC_LEAVE;
    ev->sc_nr = 0;
    ev->tgid = tgid;
    ev->arg0 = 0;
    ev->arg1 = 0;
    ev->retval = retval;
    ev->func_addr = func_addr;
    ev->fx0 = 0;
    ev->fx1 = 0;
    ev->fx2 = 0;
    ev->fx3 = 0;
    ev->flr = 0;
    ev->note[0] = '\0';
    kf_ring_publish(slot);
}

/* =========================================================================
 * Hook & Syscall Interception Engine
 * ========================================================================= */
#define MAX_SC_HOOKS 16

struct sc_rule {
    int active;
    int nr;
    int narg;
    int skip_origin;
    long spoof_retval;
};

static struct sc_rule g_sc_rules[MAX_SC_HOOKS];

#define MAX_HW_HOOKS 8
/*
 * HW breakpoint slots. The usable count is governed by the kernel's
 * hw_breakpoint core (ARMv8 usually offers 6-16 breakpoint registers;
 * other kernel users such as perf itself compete for the same pool).
 */
#define KF_RULE_MAGIC 0x584F4C21U /* "XOL!" */
struct hw_rule {
    uint32_t magic;     /* KF_RULE_MAGIC when armed; hit path verifies */
    int active;
    uint64_t vaddr;     /* PATCH site: where the BRK lives (== fault pc) */
    uint64_t paddr;     /* P-side VA for shade (Q-alias) hooks; 0 = classic
                         * hook where patch site == logical address */
    int nargs;
    int skip_origin;
    long spoof_retval;
    uint64_t hits;
    uint32_t orig_insn; /* original 32-bit instruction at vaddr */
    uint32_t cls;       /* enum kf_cls: STRAIGHT vs SIM_* */
};

static struct hw_rule g_hw_rules[MAX_HW_HOOKS];

/* =========================================================================
 * Function-Hook Engine v2.6 — BRK trampoline + user-space XOL slot.
 * =========================================================================
 * History: v2.1 wrote DBGBVR/BCR MSRs directly (wiped by the kernel's
 * context-switch save/restore — never fired). v2.2 tried the perf
 * hw_breakpoint core: registration "succeeds" but this Samsung 4.19
 * kernel NEVER installs perf breakpoints (proven with a userspace
 * control). v2.3-v2.5 patched BRK inline and restored the original
 * insn via an atomic-context TTBR0/ASID-0 dance (hw_hot_write): trace
 * hits coincided with device reboots, so that whole path is DELETED.
 *
 * v2.6 keeps the BRK patch (armed via access_remote_vm in sleepable
 * CTL context) but NEVER writes target memory from atomic context:
 *   arm:    save orig insn; kf_classify(orig) must say STRAIGHT or the
 *           hook is REFUSED loudly (branch/pc-rel/PAC/atomic/SIMD need
 *           fixups v2.6 does not do). Copy orig into the target's XOL
 *           page (one MAP_PRIVATE PROT_EXEC page of libc.so per attached
 *           tgid — file-backed exec needs no execmem; COW gives private
 *           X bytes — slot i at base+i*4, written via access_remote_vm,
 *           whose copy_to_user_page path keeps caches coherent).
 *           The mapping is made by a kthread worker (kthread_use_mm does
 *           not exist pre-5.8; use_mm/unuse_mm are kthread-only — calling
 *           them on a user task panicked v2.6.0, and cred games
 *           (__put_cred BUG_ON) panicked v2.6.1: no creds anywhere).
 *   hit:    ENTER event; skip path unchanged (regs[0]=spoof, pc=lr).
 *           trace path sets pc = xol_slot and single-steps (PSTATE.SS
 *           + MDSCR.SS): the original insn executes FOR REAL in the
 *           XOL slot — no emulation, so atomics/flags/faults behave
 *           exactly as in place.
 *   step:   pc == xol_slot+4 (stateless range match, no per-thread
 *           state: concurrent hits on one slot each complete cleanly)
 *           => pc = vaddr+4, SS cleared. The BRK stays patched forever;
 *           NOTHING is written in atomic context, on any path.
 * hook-func must run as root (access_remote_vm on another mm needs it).
 */
/* AArch64 BRK #imm encoding + our imm window (one per slot). */
#define KF_BRK_BASE 0xD4200000UL
#define KF_BRK_IMM_BASE 0x6000
#define KF_ESR_EC_BRK 0x3CU
#define KF_ESR_EC_STEP_LOW 0x32U
#define KF_ESR_EC_STEP_CUR 0x33U
#define KF_PSTATE_SS_BIT (1ULL << 21)
#define KF_MDSCR_SS_BIT (1ULL << 0)
#define KF_FOLL_WRITE 0x01U
#define KF_FOLL_FORCE 0x10U

static inline uint32_t kf_brk_insn(int slot)
{
    return (uint32_t)(KF_BRK_BASE | (((uint32_t)(KF_BRK_IMM_BASE + slot) & 0xFFFFU) << 5));
}

/* Remote-memory + task helpers, all plain functions (kallsyms-safe). */
static int (*p_access_remote_vm)(void *mm, unsigned long addr, void *buf, int len, unsigned int gup_flags) = 0;
static void *(*p_get_task_mm)(void *task) = 0;
static void *(*p_find_get_task_by_vpid)(int nr) = 0;
static void (*p_put_task_struct)(void *task) = 0;
static void (*p_mmput)(void *mm) = 0;
static int (*p_get_cpu)(void) = 0;
static void (*p_put_cpu)(void) = 0;
static int (*p_probe_kernel_write)(void *dst, const void *src, unsigned long size) = 0;
static long (*p_probe_kernel_read)(void *dst, const void *src, unsigned long size) = 0;
static long (*p_probe_user_write)(void *dst, const void *src, unsigned long size) = 0;
/* XOL page allocation in the TARGET mm (all sleepable, CTL context). */
static unsigned long (*p_vm_mmap)(void *file, unsigned long addr,
                                  unsigned long len, unsigned long prot,
                                  unsigned long flag,
                                  unsigned long offset) = 0;
/* use_mm/unuse_mm: kthread-context ONLY (calling them on a user task
 * corrupts current->mm -> EL0 abort on return; proven by a v2.6.0
 * panic+reboot). The worker below is a kthread, where they are the
 * historically correct borrow API on 4.19 (kthread_* wrappers do not
 * exist pre-5.8). */
static void (*p_use_mm_k)(void *mm) = 0;
static void (*p_flush_icache_range)(unsigned long start,
                                    unsigned long end) = 0;
static void (*p_unuse_mm_k)(void *mm) = 0;
static void *(*p_kthread_create_on_node)(int (*threadfn)(void *data),
                                         void *data, int node,
                                         const char *namefmt, ...) = 0;
static int (*p_wake_up_process)(void *task) = 0;
static int (*p_kthread_stop)(void *task) = 0;
static void (*p_schedule)(void) = 0;
/* File-backed XOL: +x anonymous mappings are execmem-denied (EACCES,
 * silent under Samsung dontaudit), and the cred-override workaround
 * died twice (first __put_cred BUG_ON, then the whole approach was
 * futile: su SID lacks execmem too). So the XOL page is a MAP_PRIVATE
 * PROT_EXEC mapping of libc.so: needs only file map rights, and COW
 * gives private executable bytes (the same mechanism the BRK patch
 * already relies on). Our file ref is closed right after vm_mmap
 * (which pins its own); no leak per map. */
static void *(*p_filp_open)(const char *filename, int flags,
                            unsigned int mode) = 0;
static int (*p_filp_close)(void *filp, void *id) = 0;
/* Blessed single-step lifecycle (replaces raw MDSCR/PSTATE writes):
 * user_enable_single_step sets TIF_SINGLESTEP + the current frame's
 * SPSR.SS eagerly; finish_ret_to_user sets MDSCR.SS lazily on ERET
 * (el0_dbg funnels through ret_to_user, so debug-ERET is covered);
 * faults/IRQs preserve it; the hook MUST disable explicitly (the arch
 * only auto-manages ptrace-handled steps). Raw manual SS bits died on
 * any fault/IRQ inside the step window (every v2.6.0-v2.6.3 trace
 * reboot). current == faulting task in our hook context. */
static void (*p_user_enable_single_step)(void *task) = 0;
static void (*p_user_disable_single_step)(void *task) = 0;

#define KF_XOL_LIB "/system/lib64/libc.so"
#define KF_PROT_READ 0x1UL
#define KF_PROT_EXEC 0x4UL
#define KF_MAP_PRIVATE 0x02UL
#define KF_MAP_ANONYMOUS 0x20UL
#define KF_PAGE_SIZE 4096UL

struct kf_xol_work {
    void *mm;
    int slot;           /* IN: rule slot (xslot = page + slot*8) */
    unsigned long base; /* IN: existing XOL page, or 0 to map fresh */
    uint64_t vaddr;     /* IN: target .text address to BRK-patch */
    uint32_t brk;       /* IN: BRK insn to plant */
    uint32_t img0;      /* IN: orig insn copy */
    uint32_t img1;      /* IN: canary word */
    unsigned long addr; /* OUT: mapping or IS_ERR */
    int wres;           /* OUT: write result */
    int done;           /* OUT: release/acquire flag */
};

static inline int kf_is_err(const void *ptr);
static void *hw_target_mm(void *task);

static int kf_xol_fn(void *data)
{
    struct kf_xol_work *w = (struct kf_xol_work *)data;
    void *f = 0;
    unsigned long addr = (unsigned long)-13L; /* default: EACCES */
    uint32_t img[2];
    int wr = -1;
    p_use_mm_k(w->mm);
    if (w->base) {
        addr = w->base; /* page already mapped for this tgid */
    } else {
        f = p_filp_open(KF_XOL_LIB, 0, 0);
        if (f && !kf_is_err(f)) {
            addr = p_vm_mmap(f, 0, KF_PAGE_SIZE,
                             KF_PROT_READ | KF_PROT_EXEC,
                             KF_MAP_PRIVATE, 0);
            /* vm_mmap holds its own file ref (vma->vm_file): drop ours
             * immediately instead of leaking one struct file per map. */
            if (p_filp_close)
                p_filp_close(f, 0);
            f = 0;
        } else {
            pr_info("[kfrida] XOL filp_open failed (%p)\n", f);
        }
    }
    if (addr && !kf_is_err((const void *)addr)) {
        uint64_t xslot = addr + (uint64_t)w->slot * 8ULL;
        /* access_remote_vm handles page dirtying & arch cache flushes safely */
        img[0] = w->img0;
        img[1] = w->img1;
        wr = p_access_remote_vm(w->mm, (unsigned long)xslot, img, 8,
                                KF_FOLL_WRITE | KF_FOLL_FORCE);
        if (w->vaddr && w->brk) {
            int br = p_access_remote_vm(w->mm, (unsigned long)w->vaddr,
                                        &w->brk, 4,
                                        KF_FOLL_WRITE | KF_FOLL_FORCE);
            if (br <= 0)
                wr = br;
        }
        /* Explicit I-cache invalidate for both written exec ranges while
         * still borrowing the target mm (VA-keyed flush needs it).
         * copy_to_user_page is not sufficient on all cores (observed
         * stale-XOL fetches); best-effort if the symbol resolves. */
        if (p_flush_icache_range && wr > 0) {
            p_flush_icache_range((unsigned long)xslot,
                                 (unsigned long)xslot + 8);
            if (w->vaddr && w->brk)
                p_flush_icache_range((unsigned long)w->vaddr,
                                     (unsigned long)w->vaddr + 4);
        }
    }
    p_unuse_mm_k(w->mm);
    if (w->mm && p_mmput)
        p_mmput(w->mm);
    w->mm = 0;
    __atomic_store_n(&w->addr, addr, __ATOMIC_RELAXED);
    __atomic_store_n(&w->wres, wr, __ATOMIC_RELAXED);
    __atomic_store_n(&w->done, 1, __ATOMIC_RELEASE);
    return 0;
}

/* One file-backed XOL page per attached tgid; slot i executes at
 * base+i*4. Left mapped on detach (one page, harmless, documented). */
static uint64_t g_xol_base = 0;
static pid_t g_xol_tgid = 0;
/* U3/U4: worker work-structs live in BSS (never CTL stack: a timed-out
 * CTL return must not invalidate memory the worker still writes), and
 * each worker owns its own mm ref (taken in CTL, released at worker
 * end) so caller teardown can't free the mm mid-worker.
 * Overlap hardening: a timed-out worker stays live while a later plant
 * runs (CTL is serial, but timeouts return early). A single static
 * struct would let the new plant overwrite mm/slot/addrs under the
 * still-running worker (wrong-process patch, mm double-put). A ring
 * of 4 isolates in-flight workers;Claim is a plain increment (CTL
 * serial). Depth > 4 needs 4 wedged workers at once — practically
 * impossible (each wedge is a minutes-long D-state stall). */
#define KF_XOL_RING_N 4
static struct kf_xol_work xol_ring[KF_XOL_RING_N];
static int xol_next = 0;
static int xol_busy = 0;

/* IS_ERR equivalent without linux/err.h dependency. */
static inline int kf_is_err(const void *ptr)
{
    return (unsigned long)ptr >= (unsigned long)-4095UL;
}

/* Write len bytes into the TARGET's address space (mm already ref'd
 * by a held task ref or by running as current). Returns bytes written
 * (>0) or <= 0 on failure. */
static int hw_remote_write(void *mm, uint64_t vaddr, const void *buf, int len)
{
    if (!mm || !p_access_remote_vm || len <= 0)
        return -1;
    return p_access_remote_vm(mm, (unsigned long)vaddr, (void *)buf, len,
                              KF_FOLL_WRITE | KF_FOLL_FORCE);
}

/* I-cache maintenance for direct (non-worker) exec writes. The XOL
 * worker flushes under the borrowed mm; SIM plants, unarm restores
 * and bulk-clear restores took the no-flush path (delayed hooks /
 * stale fetches on some cores). Sleepable CTL context only. */
static void hw_icache_flush_mm(void *mm, uint64_t addr, uint64_t len)
{
    if (!mm || !len || !p_flush_icache_range || !p_use_mm_k ||
        !p_unuse_mm_k)
        return;
    p_use_mm_k(mm);
    p_flush_icache_range((unsigned long)addr, (unsigned long)(addr + len));
    p_unuse_mm_k(mm);
}

/* XOL slot canary: 'b .' (infinite self-loop) placed right after the
 * copied insn. Three-way discriminator, observable via ps (all safe):
 *  working SS  -> step fires at xol+4, canary never executes, target
 *    completes normally (REAL values + progress);
 *  fetch+exec OK but no SS -> orig runs, target SPINS in the canary
 *    (ps STAT=R, no progress, SIGKILL-able) — proves fetch works;
 *  fetch broken -> target DIES instantly (gone from ps).
 * Spinning userspace is killable; nothing here can panic the kernel. */
#define KF_XOL_CANARY 0x14000000U

static int hw_remote_read(void *mm, uint64_t vaddr, void *buf)
{
    if (!mm || !p_access_remote_vm)
        return -1;
    return p_access_remote_vm(mm, (unsigned long)vaddr, buf, 4, 0);
}

/* NOTE: an earlier revision read task->mm / mm->pgd via extern mirrors
 * of the LKM's offset tables, but the loader leaves those unbound here
 * (read back -1). Instead: mm comes from get_task_mm() (kernel-correct
 * on any layout), used transiently under the caller's task ref. */

static struct hw_rule *hw_find_rule(uint64_t vaddr);

/* XOL slot address for a rule slot (8 bytes: orig + canary; the
 * single-step after orig lands at +4, on the canary). */
static inline uint64_t kf_xol_slot(int slot)
{
    return g_xol_base + (uint64_t)slot * 8ULL;
}

/* Map (if needed) + plant BRK + fill XOL slot, all inside a kthread
 * worker with the target mm borrowed (valid translation for the
 * explicit I-cache maintenance that stale-trap analysis showed is
 * REQUIRED — access_remote_vm alone leaves stale I-lines: 17 clean
 * executions before the first trap, then garbage-XOL execution).
 * Sleepable CTL context only. Returns 0 on success, -1 when helpers
 * are unresolvable, the thread fails, or mapping/writes fail. The
 * worker runs on its private ring slot with its OWN mm ref (U3/U4):
 * a timed-out CTL return is always safe, and caller teardown can't
 * free the mm mid-worker. A later plant claims the NEXT ring slot,
 * so it can never overwrite a still-live worker's parameters. */
static void *hw_target_mm(void *task);
static inline void hw_release_mm(void *mm);
static int xol_plant(void *task, void *mm, int slot, uint64_t vaddr,
                     uint32_t brk, uint32_t orig)
{
    struct kf_xol_work *work = &xol_ring[xol_next % KF_XOL_RING_N];
    xol_next++;
    void *th;
    void *wmm = 0;
    unsigned long tries = 20000000UL;
    unsigned long addr;
    int wres;
    if (!task || !mm || !p_vm_mmap || !p_kthread_create_on_node ||
        !p_wake_up_process || !p_kthread_stop || !p_use_mm_k ||
        !p_unuse_mm_k || !p_schedule || !p_filp_open || !p_access_remote_vm ||
        !p_get_task_mm || !p_mmput)
        return -1;
    /* NOTE: plain ops, NOT __atomic_exchange_n: the toolchain lowers
     * 4-byte exchange to a libgcc __aarch64_swp4_acq call, which the
     * kernel module loader cannot resolve (load fails). Check-then-set
     * is safe because KernelPatch dispatches CTL commands serially. */
    if (xol_busy) {
        pr_info("[kfrida] XOL worker busy, hook refused (serialize arms)\n");
        return -1;
    }
    xol_busy = 1;
    /* Extra mm ref owned by the worker (released at worker end). */
    wmm = p_get_task_mm(task);
    if (!wmm || kf_is_err(wmm)) {
            xol_busy = 0; /* plain store: keep LSE helpers out (see NOTE) */
        return -1;
    }
    work->mm = wmm;
    work->slot = slot;
    work->base = (g_xol_base && g_xol_tgid == g_target_tgid) ?
                g_xol_base : 0;
    work->vaddr = vaddr;
    work->brk = brk;
    work->img0 = orig;
    work->img1 = KF_XOL_CANARY;
    work->addr = 0;
    work->wres = -1;
    work->done = 0;
    th = p_kthread_create_on_node(kf_xol_fn, work, -1, "kfrida_xol");
    if (!th || kf_is_err(th)) {
        pr_info("[kfrida] XOL kthread create failed\n");
        if (p_mmput)
            p_mmput(wmm);
        xol_busy = 0; /* plain store: keep LSE helpers out (see NOTE) */
        return -1;
    }
    p_wake_up_process(th);
    while (!__atomic_load_n(&work->done, __ATOMIC_ACQUIRE)) {
        if (!tries--)
            break;
        if ((tries & 0xFFUL) == 0)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    /* #8: NEVER kthread_stop a live worker. Stop on a thread wedged in
     * D-state (disk reclaim on a 24MB-free phone) hangs CTL forever in
     * D -> hung-task watchdog -> panic -> reboot. Each worker owns its
     * private ring slot, so a timeout return is memory-safe; the worker
     * owns its mm ref and completes into its own storage whenever it
     * unblocks. */
    if (!__atomic_load_n(&work->done, __ATOMIC_ACQUIRE)) {
        pr_info("[kfrida] XOL worker stuck (private ring slot: safe, hook refused)\n");
        xol_busy = 0; /* BUGFIX: timeout must release the gate, else every
                        * future hook_func/hook_q is refused until reload. */
        return -1;
    }
    p_kthread_stop(th);
    xol_busy = 0; /* plain store: keep LSE helpers out (see NOTE) */
    addr = __atomic_load_n(&work->addr, __ATOMIC_RELAXED);
    wres = __atomic_load_n(&work->wres, __ATOMIC_RELAXED);
    if (!addr || kf_is_err((const void *)addr)) {
        pr_info("[kfrida] XOL vm_mmap failed (%lx)\n", addr);
        return -1;
    }
    if (wres <= 0) {
        pr_info("[kfrida] XOL plant writes failed (%d)\n", wres);
        return -1;
    }
    if (!work->base)
        pr_info("[kfrida] XOL page at 0x%llx for tgid %d\n",
                (unsigned long long)addr, (int)g_target_tgid);
    g_xol_base = (uint64_t)addr;
    g_xol_tgid = g_target_tgid;
    { /* Read-back from CTL (data side) as a second opinion. */
        uint32_t verify = 0;
        void *task2 = p_find_get_task_by_vpid((int)g_target_tgid);
        if (task2 && !kf_is_err(task2)) {
            void *mm2 = hw_target_mm(task2);
            if (mm2 && hw_remote_read(mm2, g_xol_base +
                                      (uint64_t)slot * 8ULL,
                                      &verify) > 0 && verify == orig)
                pr_info("[kfrida] XOL slot %d verified 0x%08x\n",
                        slot, verify);
            else
                pr_info("[kfrida] XOL slot %d VERIFY FAIL: wrote 0x%08x read 0x%08x\n",
                        slot, orig, verify);
            hw_release_mm(mm2);
            if (p_put_task_struct)
                p_put_task_struct(task2);
        }
    }
    return 0;
}

static struct hw_rule *hw_find_rule(uint64_t vaddr)
{
    for (int i = 0; i < MAX_HW_HOOKS; i++) {
        if (!g_hw_rules[i].active)
            continue;
        /* Dual-key: match patch site (fault pc) or P-side VA so
         * spoof/skip/unhook/list accept either address. */
        if (g_hw_rules[i].vaddr == vaddr ||
            (g_hw_rules[i].paddr && g_hw_rules[i].paddr == vaddr))
            return &g_hw_rules[i];
    }
    return 0;
}

/* Get the attached target's mm. TAKES an mm_users ref (get_task_mm
 * semantics) — every caller MUST hw_release_mm() after last use, or mm
 * structs pile up unfreeable. Safe: all uses run under a held task ref
 * in sleepable CTL context, so the mm cannot vanish mid-use. */
static void *hw_target_mm(void *task)
{
    void *mm;
    if (!task || !p_get_task_mm)
        return 0;
    mm = p_get_task_mm(task);
    if (!mm || kf_is_err(mm))
        return 0;
    return mm;
}

static inline void hw_release_mm(void *mm)
{
    if (mm && p_mmput)
        p_mmput(mm);
}

/* PID-reuse guard: hook entries must call this instead of the bare tgid
 * compare. get_task_mm() takes an mm_users ref -> always mmput after
 * the compare, or mm structs pile up unfreeable (the exact leak this
 * guard was built to prevent). */
static int target_is_current(pid_t tgid)
{
    void *cur_mm;
    int match;
    if (g_target_tgid <= 0 || tgid != g_target_tgid)
        return 0;
    if (!g_target_mm || !p_get_task_mm || !p_mmput)
        return 1; /* pinning unavailable: legacy tgid-only behavior */
    cur_mm = p_get_task_mm(current);
    if (!cur_mm || kf_is_err(cur_mm))
        return 0; /* kthread or exiting task: never our target */
    match = (cur_mm == g_target_mm);
    p_mmput(cur_mm);
    if (!match && !reuse_warned) {
        reuse_warned = 1;
        pr_info("[kfrida] PID-REUSE? tgid %d mm mismatch, ignoring hooks\n",
                (int)tgid);
    }
    return match;
}

/* Arm a slot; existing vaddr entry is updated in place.
 * hw_arm_at separates the READ site (pristine P VA, where orig is
 * sampled) from the PATCH site (where the BRK lands). Classic hooks
 * pass the same address for both; shade (Q-alias) hooks read P and
 * patch Q so the scanner never sees the BRK.
 * Returns slot >= 0, -1 when the registry is full, -2 when the
 * remote patch failed (API missing / bad address / target gone),
 * -3 when the first instruction is not XOL-safe (hook refused). */
static int hw_arm_at(uint64_t paddr, uint64_t qaddr, int nargs)
{
    struct hw_rule *exist = hw_find_rule(qaddr);
    void *task, *mm;
    uint32_t orig = 0, brk = 0;
    uint64_t xslot;
    int slot = -1;
    if (!qaddr)
        return -2;
    if (exist) {
        exist->nargs = nargs;
        return (int)(exist - g_hw_rules);
    }
    if (g_target_tgid <= 0 || !p_find_get_task_by_vpid || !p_access_remote_vm)
        return -2;
    for (int i = 0; i < MAX_HW_HOOKS; i++) {
        if (!g_hw_rules[i].active) { slot = i; break; }
    }
    if (slot == -1)
        return -1;
    task = p_find_get_task_by_vpid((int)g_target_tgid);
    if (!task || kf_is_err(task))
        return -2;
    mm = hw_target_mm(task);
    if (!mm) {
        if (p_put_task_struct)
            p_put_task_struct(task);
        return -2;
    }
    if (hw_remote_read(mm, paddr, &orig) <= 0) {
        pr_info("[kfrida] remote read of 0x%llx failed\n",
                (unsigned long long)paddr);
        hw_release_mm(mm);
        if (p_put_task_struct)
            p_put_task_struct(task);
        return -2;
    }
    enum kf_cls cls = kf_classify(orig);
    if (!kf_is_hookable(cls)) {
        pr_info("[kfrida] REFUSE hook at 0x%llx: first insn 0x%08x class=%d\n",
                (unsigned long long)paddr, orig, (int)cls);
        hw_release_mm(mm);
        if (p_put_task_struct)
            p_put_task_struct(task);
        return -3;
    }

    brk = kf_brk_insn(slot);

    if (cls == KF_CLS_STRAIGHT) {
        /* All planting (XOL slot fill + BRK + I-cache maintenance) happens
         * inside the worker with the target mm borrowed. BRK lands at
         * the PATCH site (Q for shade hooks). */
        if (xol_plant(task, mm, slot, qaddr, brk, orig)) {
            hw_release_mm(mm);
            if (p_put_task_struct)
                p_put_task_struct(task);
            return -2;
        }
        xslot = kf_xol_slot(slot);
    } else {
        /* Simulated instruction: no XOL slot needed, zero stepping needed */
        if (hw_remote_write(mm, qaddr, &brk, 4) <= 0) {
            pr_info("[kfrida] remote patch of 0x%llx failed\n",
                    (unsigned long long)qaddr);
            hw_release_mm(mm);
            if (p_put_task_struct)
                p_put_task_struct(task);
            return -2;
        }
        /* Direct exec write: explicit I-cache maintenance (the worker
         * path does this under the borrowed mm; SIM skipped it). */
        hw_icache_flush_mm(mm, qaddr, 4);
        xslot = 0;
    }

    hw_release_mm(mm);
    if (p_put_task_struct)
        p_put_task_struct(task);

    g_hw_rules[slot].magic = KF_RULE_MAGIC;
    g_hw_rules[slot].active = 1;
    g_hw_rules[slot].vaddr = qaddr;
    g_hw_rules[slot].paddr = (paddr != qaddr) ? paddr : 0;
    g_hw_rules[slot].nargs = nargs;
    g_hw_rules[slot].skip_origin = 0;
    g_hw_rules[slot].spoof_retval = 0;
    g_hw_rules[slot].hits = 0;
    g_hw_rules[slot].orig_insn = orig;
    g_hw_rules[slot].cls = (uint32_t)cls;

    pr_info("[kfrida] ARM slot=%d patch=0x%llx porig=0x%llx xol=0x%llx cls=%d\n",
            slot, (unsigned long long)qaddr, (unsigned long long)paddr,
            (unsigned long long)xslot, (int)cls);
    return slot;
}

/* Classic hook: read site == patch site. */
static int hw_arm(uint64_t vaddr, int nargs)
{
    return hw_arm_at(vaddr, vaddr, nargs);
}

/* Shade (Q-alias) hook: sample orig at P, plant BRK at Q. */
static int hw_arm_q(uint64_t paddr, uint64_t qaddr, int nargs)
{
    return hw_arm_at(paddr, qaddr, nargs);
}

static int hw_unarm(uint64_t vaddr)
{
    struct hw_rule *r = hw_find_rule(vaddr);
    uint64_t patch;
    if (!r)
        return -1;
    patch = r->vaddr;
    /* Best-effort restore at the PATCH site (Q for shade hooks;
     * P was never touched). H1: verify the live mm is our PINNED
     * mm, not an innocent recycled pid's. */
    if (g_target_tgid > 0 && p_find_get_task_by_vpid) {
        void *task = p_find_get_task_by_vpid((int)g_target_tgid);
        if (task && !kf_is_err(task)) {
            void *mm = hw_target_mm(task);
            if (mm && g_target_mm && mm == g_target_mm) {
                uint32_t orig = r->orig_insn;
                hw_remote_write(mm, patch, &orig, 4);
                hw_icache_flush_mm(mm, patch, 4);
            } else if (mm) {
                pr_info("[kfrida] unarm skipped: tgid %d mm mismatch (recycled?), no write\n",
                        (int)g_target_tgid);
            }
            hw_release_mm(mm);
            if (p_put_task_struct)
                p_put_task_struct(task);
        }
    }
    r->magic = 0;
    r->active = 0;
    r->vaddr = 0;
    r->paddr = 0;
    return 0;
}

static void hw_clear_all_rules(void)
{
    void *task = 0, *mm = 0;
    int mm_ok = 0;
    if (g_target_tgid > 0 && p_find_get_task_by_vpid) {
        task = p_find_get_task_by_vpid((int)g_target_tgid);
        if (task && kf_is_err(task))
            task = 0;
        if (task)
            mm = hw_target_mm(task);
        /* H1: only restore into the PINNED mm. A recycled pid's mm
         * must never receive our orig bytes. */
        mm_ok = (mm && g_target_mm && mm == g_target_mm);
        if (mm && !mm_ok)
            pr_info("[kfrida] clear skipped restores: tgid %d mm mismatch (recycled?)\n",
                    (int)g_target_tgid);
    }
    for (int i = 0; i < MAX_HW_HOOKS; i++) {
        if (g_hw_rules[i].active && mm_ok) {
            uint32_t orig = g_hw_rules[i].orig_insn;
            hw_remote_write(mm, g_hw_rules[i].vaddr, &orig, 4);
            hw_icache_flush_mm(mm, g_hw_rules[i].vaddr, 4);
        }
        g_hw_rules[i].magic = 0;
        g_hw_rules[i].active = 0;
        g_hw_rules[i].vaddr = 0;
        g_hw_rules[i].paddr = 0;
    }
    g_xol_base = 0; /* page itself stays mapped in the old target: harmless */
    g_xol_tgid = 0;
    hw_release_mm(mm);
    if (task && p_put_task_struct)
        p_put_task_struct(task);
}

/* =========================================================================
 * Function-Hook Engine v3 — TRUE hardware breakpoints (zero .text writes).
 * =========================================================================
 * Why: Appdome's DetectInlineHooks checksums code sections, so ANY BRK
 * patch in .text (v2.3-v2.7 engine) trips a threat popup + exit within
 * seconds. CPU debug registers leave target memory 100% untouched:
 * invisible to checksums, PLT/GOT checks, maps whitelists, TracerPid,
 * thread enumeration and port scans simultaneously.
 *
 * How: the kernel's own hw_breakpoint core does the hard parts —
 * per-task registration (register_user_hw_breakpoint), context-switch
 * save/restore of DBGBVR/BCR (v2.1's raw-MSR attempt died here), and
 * single-step resume after the trap. We only observe: the overflow
 * handler captures x0-x3/lr/pc and pushes a FUNC_ENTER event.
 * Runs fully from EL1; no userspace footprint of any kind.
 *
 * Constraints: ARMv8 typically offers ~6 breakpoint registers shared
 * with any other perf user; MAX_PERF_BP caps us at 8 (register fails
 * loudly when the pool is exhausted). Execute-only (X) breakpoints,
 * kernel excluded. attr.size is probed (112/104/96) because Samsung
 * backports can shift perf_event_attr.
 */
#define KF_PERF_TYPE_BREAKPOINT 5u
#define KF_HW_BP_X 4u
#define KF_HW_BP_LEN_4 4u
#define KF_PERF_FLAG_EXCLUDE_KERNEL (1ULL << 5)
#define KF_PERF_FLAG_EXCLUDE_HV (1ULL << 6)
#define MAX_PERF_BP 8

/* Exact 4.19 perf_event_attr layout (112 bytes); size field probed. */
struct kf_perf_attr {
    uint32_t type;
    uint32_t size;
    uint64_t config;
    uint64_t sample_period;
    uint64_t sample_type;
    uint64_t read_format;
    uint64_t flags;
    uint32_t wakeup_events;
    uint32_t bp_type;
    uint64_t bp_addr;
    uint64_t bp_len;
    uint64_t branch_sample_type;
    uint64_t sample_regs_user;
    uint32_t sample_stack_user;
    int32_t clockid;
    uint64_t sample_regs_intr;
    uint32_t aux_watermark;
    uint16_t sample_max_stack;
    uint16_t reserved_2;
    uint32_t aux_sample_size;
    uint32_t reserved_3;
    /* v2.8.1: pad to 128 so size-probing 128 never over-reads the stack
     * (bp_addr/bp_len share offsets with config1/config2 as unions;
     * all BP fields live below 112 — the tail is inert for breakpoints). */
    uint64_t reserved_pad;
};

/* Head of kernel struct pt_regs == struct user_pt_regs (regs/sp/pc/pstate). */
struct kf_user_regs {
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
};

struct kf_perf_bp {
    int active;
    uint64_t vaddr;
    int nargs;
    uint64_t hits;
    void *evt; /* struct perf_event *, released via unregister_hw_breakpoint */
    void *tsk; /* pinned task ref while armed (released on unarm) */
};

static struct kf_perf_bp g_perf_bp[MAX_PERF_BP];
static void *(*p_register_user_hw_bp)(void *attr, void *handler, void *ctx, void *tsk) = 0;
static void (*p_unregister_hw_bp)(void *bp) = 0;
static int (*p_perf_event_enable)(void *event) = 0;
static int (*p_hw_breakpoint_slots)(int type) = 0;
/* v2.8.0: per-CPU MDSCR_EL1 programming. MDE (bit15) + KDE (bit13)
 * must be set or the CPU never raises monitor debug exceptions:
 * breakpoints "register" but stay silent (proven by bpinfo
 * mdscr=0x1000 on this Samsung 4.19). HDE (bit14) stays 0. */
#define KF_MDSCR_MDE (1ULL << 15)
#define KF_MDSCR_KDE (1ULL << 13)
#define KF_MDSCR_WANT (KF_MDSCR_MDE | KF_MDSCR_KDE)
/* #10: index space covers realistic topologies (Aff1*4+Aff0 overflows 8
 * on >2 clusters); touched[] tracks which slots hold a saved original
 * so restore never writes a slot it didn't save. */
#define KF_MAX_CPUS 16
static unsigned char g_mdscr_touched[KF_MAX_CPUS];
static void (*p_on_each_cpu)(void (*func)(void *info), void *info, int wait) = 0;
static uint64_t g_mdscr_saved[KF_MAX_CPUS];
static int g_mdscr_enabled = 0;
static void kf_mdscr_enable_all(void);
static void kf_mdscr_restore_all(void);
/* v2.8.2 DIAG: DIE_DEBUG notifier probe. If the kernel routes HW-breakpoint
 * exceptions through notify_die (hw_breakpoint_exceptions_notify exists
 * in kallsyms), our notifier observes the exact delivery path and its
 * val/regs — telling us why the perf overflow handler stays silent. */
struct kf_notifier_block {
    int (*notifier_call)(struct kf_notifier_block *nb, unsigned long val,
                         void *data);
    struct kf_notifier_block *next;
    int priority;
};
struct kf_die_args {
    void *regs;         /* struct pt_regs * */
    const char *str;
    long err;
    int trapnr;
    int signr;
};
static int (*p_register_die_notifier)(void *nb) = 0;
static int (*p_unregister_die_notifier)(void *nb) = 0;
/* notifier.h: NOTIFY_DONE stops the chain (wrong for observe-only),
 * NOTIFY_OK lets later notifiers (kgdb/kdump/lockdep) run. */
#define KF_NOTIFY_OK 1
static struct kf_notifier_block g_die_nb;
static int die_nb_on = 0;
static int kf_die_callback(struct kf_notifier_block *nb, unsigned long val,
                           void *data);
/* Lazy die-watch: registered at attach, unregistered at detach (both
 * sleepable CTL). Kept out of load/unload so unload never pays
 * synchronize_rcu. */
static void kf_die_on(void)
{
    if (die_nb_on || !p_register_die_notifier || !p_unregister_die_notifier)
        return;
    g_die_nb.notifier_call = kf_die_callback;
    g_die_nb.next = 0;
    g_die_nb.priority = 1;
    p_register_die_notifier(&g_die_nb);
    die_nb_on = 1;
}
static void kf_die_off(void)
{
    /* Test-and-clear FIRST: a concurrent detach/exit must not double-
     * unregister (chain corruption) nor double-pay synchronize_rcu.
     * CAS keeps this LL/SC (loadable: no outline-atomics libcalls). */
    int expect = 1;
    if (!p_unregister_die_notifier) {
        die_nb_on = 0;
        return;
    }
    if (!__atomic_compare_exchange_n(&die_nb_on, &expect, 0, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return;
    p_unregister_die_notifier(&g_die_nb);
}
static int kf_die_callback(struct kf_notifier_block *nb, unsigned long val,
                            void *data)
{
    static int die_n = 0;
    struct kf_die_args *args = (struct kf_die_args *)data;
    (void)nb;
    /* Observe the TARGET's delivery path only: a global counter goes
     * silent after 8 unrelated system die events. */
    if (g_target_tgid > 0 && get_current_tgid() != g_target_tgid)
        return KF_NOTIFY_OK;
    if (die_n >= 8)
        return KF_NOTIFY_OK;
    die_n++;
    {
        /* struct pt_regs comes from the included headers (same type the
         * BRK engine uses): regs[31], sp, pc, pstate. Panic paths must
         * never fault: probe before deref. */
        struct pt_regs *r = args ? (struct pt_regs *)args->regs : 0;
        struct pt_regs tmp;
        if (!r || is_bad_address(r) || !p_probe_kernel_read ||
            p_probe_kernel_read(&tmp, r, sizeof(tmp)) != 0) {
            pr_info("[kfrida] DIE-NOTIFY val=%lu regs unreadable\n", val);
        } else {
            /* r provably non-NULL here (first condition excluded it). */
            pr_info("[kfrida] DIE-NOTIFY val=%lu pc=0x%llx x0=0x%llx tgid=%d\n",
                    val, (unsigned long long)r->pc,
                    (unsigned long long)r->regs[0], (int)get_current_tgid());
        }
    }
    return KF_NOTIFY_OK;
}

/* Overflow handler: debug-exception (atomic) context — observe only.
 * Match pc == vaddr or vaddr+4 (ARM reports ELR either way depending
 * on the breakpoint flavor); anything else is ignored. */
static void kf_bp_overflow(void *event, void *data, void *regs)
{
    struct kf_user_regs *r = (struct kf_user_regs *)regs;
    uint64_t pc;
    int i;
    (void)event;
    (void)data;
    /* v2.8.0 DIAG: unconditional entry log (capped) to prove whether the
     * kernel invokes us at all. Placed BEFORE the !r check on purpose:
     * silence here means never-called; garbage pc means prototype
     * mismatch. Remove once delivery is confirmed. */
    {
        static int bp_diag_n = 0;
        if (bp_diag_n < 5) {
            bp_diag_n++;
            pr_info("[kfrida] PERF-BP overflow entry event=%p data=%p regs=%p\n",
                    event, data, regs);
        }
    }
    if (!r)
        return;
    /* v2.8.4: bulletproof the regs deref. If the kernel passes a garbage
     * regs pointer (prototype mismatch), a raw deref is an el1_da
     * panic/reboot. probe first: unreadable => log + return, never fault.
     * (Post-mortem of two identical el1_da reboots with HWB armed.) */
    {
        static int bad_n = 0;
        struct kf_user_regs tmp;
        if (is_bad_address(r) || !p_probe_kernel_read ||
            p_probe_kernel_read(&tmp, r, sizeof(tmp)) != 0) {
            if (bad_n < 5) {
                bad_n++;
                pr_info("[kfrida] PERF-BP regs unreadable regs=%p, skipping (no fault)\n",
                        regs);
            }
            return;
        }
    }
    pc = r->pc;
    for (i = 0; i < MAX_PERF_BP; i++) {
        if (g_perf_bp[i].active &&
            (g_perf_bp[i].vaddr == pc || g_perf_bp[i].vaddr + 4 == pc)) {
            if (!g_perf_bp[i].hits)
                pr_info("[kfrida] PERF-BP first hit vaddr=0x%llx pc=0x%llx x0=0x%llx\n",
                        (unsigned long long)g_perf_bp[i].vaddr,
                        (unsigned long long)pc,
                        (unsigned long long)r->regs[0]);
            g_perf_bp[i].hits++;
            push_func_enter(g_target_tgid, g_perf_bp[i].vaddr, r->regs[0], r->regs[1],
                            r->regs[2], r->regs[3], r->regs[30], "hwbp");
            return;
        }
    }
}

/* Arm a true HW breakpoint. Returns slot >= 0, -1 slots full,
 * -2 registration failed (dmesg has the errno). */
static int perf_arm(uint64_t vaddr, int nargs)
{
    static const uint32_t try_sizes[] = { 128, 112, 104, 96 };
    void *task;
    int slot = -1;
    int i;
    for (i = 0; i < MAX_PERF_BP; i++) {
        if (g_perf_bp[i].active && g_perf_bp[i].vaddr == vaddr) {
            g_perf_bp[i].nargs = nargs;
            return i;
        }
        if (!g_perf_bp[i].active && slot < 0)
            slot = i;
    }
    if (slot < 0)
        return -1;
    if (g_target_tgid <= 0 || !p_find_get_task_by_vpid ||
        !p_register_user_hw_bp || !p_unregister_hw_bp)
        return -2;
    /* v2.8.0: without MDE+KDE the CPU never raises the exception and
     * registration stays silent (bpinfo mdscr=0x1000). Enable first. */
    kf_mdscr_enable_all();
    task = p_find_get_task_by_vpid((int)g_target_tgid);
    if (!task || kf_is_err(task))
        return -2;
    for (i = 0; i < 4; i++) {
        struct kf_perf_attr attr;
        void *evt;
        k_memset(&attr, 0, sizeof(attr));
        attr.type = KF_PERF_TYPE_BREAKPOINT;
        attr.size = try_sizes[i];
        attr.bp_addr = vaddr;
        attr.bp_len = KF_HW_BP_LEN_4;
        attr.bp_type = KF_HW_BP_X;
        /* v2.8.1: match the working userspace control byte-for-byte
         * (it sets exclude_hv too). */
        attr.flags = KF_PERF_FLAG_EXCLUDE_KERNEL | KF_PERF_FLAG_EXCLUDE_HV;
        evt = p_register_user_hw_bp(&attr, (void *)kf_bp_overflow, 0, task);
        if (!kf_is_err(evt)) {
            int en_rc = -999;
            /* v2.8.5 EXPERIMENT: skip the explicit enable. Hypothesis:
             * create may already leave the event active on this kernel
             * and our p_perf_event_enable call may be a no-op (or worse).
             * Userspace enables via ioctl on the same function — if the
             * event works WITHOUT our call, the call was the poison. */
            /* if (p_perf_event_enable)
                en_rc = p_perf_event_enable(evt); */
            g_perf_bp[slot].active = 1;
            g_perf_bp[slot].vaddr = vaddr;
            g_perf_bp[slot].nargs = nargs;
            g_perf_bp[slot].hits = 0;
            g_perf_bp[slot].evt = evt;
            g_perf_bp[slot].tsk = task;
            pr_info("[kfrida] PERF-BP slot=%d vaddr=0x%llx (attrsize=%u enable_rc=%d)\n",
                    slot, (unsigned long long)vaddr, try_sizes[i], en_rc);
            return slot;
        } else {
            long code = (long)evt;
            if (code != -7) { /* not -E2BIG: real error, stop probing */
                pr_info("[kfrida] PERF-BP register failed vaddr=0x%llx err=%ld size=%u\n",
                        (unsigned long long)vaddr, code, try_sizes[i]);
                if (p_put_task_struct)
                    p_put_task_struct(task);
                return -2;
            }
        }
    }
    pr_info("[kfrida] PERF-BP register failed vaddr=0x%llx (all attr sizes E2BIG)\n",
            (unsigned long long)vaddr);
    if (p_put_task_struct)
        p_put_task_struct(task);
    return -2;
}

/* v2.8.2: use-after-free guard. The kernel frees a task's perf events
 * on task exit — but our slot still holds evt/tsk. Calling unregister
 * on the freed event corrupts the heap (delayed el1_da panic/reboot,
 * exactly the "phone died after HWB sessions" pattern: every target
 * died before detach). Release rule: unregister ONLY if the slot's
 * pinned task is still the live holder of the numeric tgid; otherwise
 * the kernel already tore the event down — just drop our refs. */
static int perf_slot_task_live(void *slot_tsk)
{
    void *cur;
    void *mm = 0;
    int live = 0;
    if (!slot_tsk || !p_find_get_task_by_vpid || g_target_tgid <= 0)
        return 0;
    cur = p_find_get_task_by_vpid((int)g_target_tgid);
    if (!cur || kf_is_err(cur))
        return 0;
    /* U1: pointer identity is NOT liveness — find_get_task_by_vpid
     * returns zombies (until reaped). A zombie passed the old check and
     * unregister ran on a kernel-freed event (heap UAF -> el1_da).
     * Zombies dropped their mm at exit_mm, live tasks never have NULL
     * mm here: require identity AND a live mm. Residual race
     * (live-at-check, dead-before-unregister) is microseconds wide and
     * accepted; the zombie window (seconds-to-infinite) is closed. */
    if (cur == slot_tsk && p_get_task_mm) {
        mm = p_get_task_mm(cur);
        if (mm && !kf_is_err(mm))
            live = 1;
        if (mm && p_mmput)
            p_mmput(mm);
    }
    if (p_put_task_struct)
        p_put_task_struct(cur);
    return live;
}

static void perf_slot_release(int i)
{
    if (g_perf_bp[i].evt && p_unregister_hw_bp &&
        perf_slot_task_live(g_perf_bp[i].tsk)) {
        p_unregister_hw_bp(g_perf_bp[i].evt);
    } else if (g_perf_bp[i].evt) {
        pr_info("[kfrida] PERF-BP slot=%d target gone, skipping unregister (kernel freed event)\n",
                i);
    }
    if (g_perf_bp[i].tsk && p_put_task_struct)
        p_put_task_struct(g_perf_bp[i].tsk);
    g_perf_bp[i].active = 0;
    g_perf_bp[i].vaddr = 0;
    g_perf_bp[i].evt = 0;
    g_perf_bp[i].tsk = 0;
}

static int perf_unarm(uint64_t vaddr)
{
    int i;
    for (i = 0; i < MAX_PERF_BP; i++) {
        if (g_perf_bp[i].active && g_perf_bp[i].vaddr == vaddr) {
            perf_slot_release(i);
            return 0;
        }
    }
    return -1;
}

/* IPI body: runs on each CPU (atomic, no sleep, no kallsyms, no
 * get_cpu dependency — get_cpu/put_cpu may not resolve on this
 * kernel). CPU index from MPIDR_EL1 (Aff1*4+Aff0; correct for this
 * 8-core MT6765; out-of-range CPUs are still programmed, just not
 * saved for restore). */
static int kf_mpidr_cpu(void)
{
    uint64_t mpidr = 0;
    int cpu;
    __asm__ volatile("mrs %0, MPIDR_EL1" : "=r"(mpidr));
    cpu = (int)(((mpidr >> 8) & 0xFFu) * 4u + (mpidr & 0xFFu));
    return cpu;
}

/* IPI body: runs on each CPU (atomic, no sleep, no kallsyms). */
static void kf_mdscr_ipi_set(void *info)
{
    uint64_t cur = 0, want;
    int cpu;
    (void)info;
    cpu = kf_mpidr_cpu();
    __asm__ volatile("mrs %0, MDSCR_EL1" : "=r"(cur));
    if (cpu >= 0 && cpu < KF_MAX_CPUS) {
        g_mdscr_saved[cpu] = cur;
        g_mdscr_touched[cpu] = 1;
    }
    want = cur | KF_MDSCR_WANT;
    if (want != cur) {
        __asm__ volatile("msr MDSCR_EL1, %0" :: "r"(want));
        __asm__ volatile("isb" ::: "memory");
    }
}

/* IPI body: restore saved MDSCR on each CPU. */
static void kf_mdscr_ipi_restore(void *info)
{
    uint64_t cur = 0;
    int cpu;
    (void)info;
    cpu = kf_mpidr_cpu();
    if (cpu < 0 || cpu >= KF_MAX_CPUS || !g_mdscr_touched[cpu])
        return;
    __asm__ volatile("mrs %0, MDSCR_EL1" : "=r"(cur));
    if ((cur & KF_MDSCR_WANT) != (g_mdscr_saved[cpu] & KF_MDSCR_WANT)) {
        __asm__ volatile("msr MDSCR_EL1, %0" :: "r"(g_mdscr_saved[cpu]));
        __asm__ volatile("isb" ::: "memory");
    }
}

/* Enable MDE+KDE on all online CPUs (idempotent). Called lazily on
 * first perf_arm so the BRK engine never depends on debug state.
 * CPUs hotplugged later miss out (Phase 3); offline CPUs at enable
 * time are simply not programmed. */
static void kf_mdscr_enable_all(void)
{
    int i;
    if (g_mdscr_enabled)
        return;
    if (!p_on_each_cpu) {
        pr_info("[kfrida] MDSCR enable: no on_each_cpu, programming local CPU only\n");
        kf_mdscr_ipi_set(0);
        g_mdscr_enabled = 1;
        return;
    }
    for (i = 0; i < KF_MAX_CPUS; i++) {
        g_mdscr_saved[i] = 0;
        g_mdscr_touched[i] = 0;
    }
    p_on_each_cpu(kf_mdscr_ipi_set, 0, 1);
    g_mdscr_enabled = 1;
    pr_info("[kfrida] MDSCR MDE+KDE set on all CPUs (saved per-cpu originals)\n");
}

static void kf_mdscr_restore_all(void)
{
    if (!g_mdscr_enabled)
        return;
    if (p_on_each_cpu)
        p_on_each_cpu(kf_mdscr_ipi_restore, 0, 1);
    else
        kf_mdscr_ipi_restore(0);
    g_mdscr_enabled = 0;
    pr_info("[kfrida] MDSCR restored on all CPUs\n");
}

/* v2.8.0 DIAG: snapshot physical DBGBVR/BCR on every CPU. Read-only
 * (BCR untouched) — proves whether the perf core actually installed
 * our breakpoint anywhere. */
static uint64_t g_hwb_bvr[KF_MAX_CPUS][6];
static uint64_t g_hwb_bcr[KF_MAX_CPUS][6];
#define KF_MRS_BR(n, cpu, arr) do { uint64_t __t = 0; \
    if ((n) == 0) __asm__ volatile("mrs %0, dbgbvr0_el1" : "=r"(__t)); \
    else if ((n) == 1) __asm__ volatile("mrs %0, dbgbvr1_el1" : "=r"(__t)); \
    else if ((n) == 2) __asm__ volatile("mrs %0, dbgbvr2_el1" : "=r"(__t)); \
    else if ((n) == 3) __asm__ volatile("mrs %0, dbgbvr3_el1" : "=r"(__t)); \
    else if ((n) == 4) __asm__ volatile("mrs %0, dbgbvr4_el1" : "=r"(__t)); \
    else __asm__ volatile("mrs %0, dbgbvr5_el1" : "=r"(__t)); \
    (arr)[cpu][n] = __t; } while (0)
#define KF_MRS_BC(n, cpu, arr) do { uint64_t __t = 0; \
    if ((n) == 0) __asm__ volatile("mrs %0, dbgbcr0_el1" : "=r"(__t)); \
    else if ((n) == 1) __asm__ volatile("mrs %0, dbgbcr1_el1" : "=r"(__t)); \
    else if ((n) == 2) __asm__ volatile("mrs %0, dbgbcr2_el1" : "=r"(__t)); \
    else if ((n) == 3) __asm__ volatile("mrs %0, dbgbcr3_el1" : "=r"(__t)); \
    else if ((n) == 4) __asm__ volatile("mrs %0, dbgbcr4_el1" : "=r"(__t)); \
    else __asm__ volatile("mrs %0, dbgbcr5_el1" : "=r"(__t)); \
    (arr)[cpu][n] = __t; } while (0)
static void kf_hwb_ipi_read(void *info)
{
    int cpu, i;
    (void)info;
    cpu = kf_mpidr_cpu();
    if (cpu < 0 || cpu >= KF_MAX_CPUS)
        return;
    for (i = 0; i < 6; i++) {
        KF_MRS_BR(i, cpu, g_hwb_bvr);
        KF_MRS_BC(i, cpu, g_hwb_bcr);
    }
}

static void perf_clear_all(void)
{
    int i;
    for (i = 0; i < MAX_PERF_BP; i++) {
        if (g_perf_bp[i].active)
            perf_slot_release(i);
    }
}

/* =========================================================================
 * Debug-exception hook (do_debug_exception wrapper) + BRK/XOL engine.
 *
 * do_debug_exception(addr=fault_addr, esr, regs) is hooked with argno 3.
 * Two exception classes handled, everything else ignored:
 *  - EC 0x3C (BRK): imm16 = esr&0xFFFF (ESR.ISS bits, NOT the insn
 *    position). Ours iff imm-0x6000 is an armed slot AND pc == vaddr.
 *  - EC 0x32/0x33 (single-step): completes an XOL step; any live rule whose
 *    xol_slot+4 == pc gets pc = vaddr+4, SS cleared. Stateless: no
 *    per-thread state, concurrent hits on one slot complete cleanly.
 * ATOMIC-SAFETY: the hook runs with preemption disabled, so the hot
 * path touches REGS AND MSRS ONLY — zero target-memory writes on any
 * path (the v2.3-v2.5 TTBR0 hot-write is deleted). access_remote_vm /
 * get_task_mm / vm_mmap (sleepable) are restricted to CTL context
 * (arm/unarm). Every exception we handle sets skip_origin so the
 * kernel's own BRK path (SIGTRAP) never fires on top of us.
 *
 * FUNC_LEAVE caveat (best-effort v1): true function-return observation
 * would need a return probe (LR breakpoint). Here LEAVE is emitted
 * immediately after ENTER when skip/spoof applies: for skip_origin=1 we
 * set regs[0]=spoof_retval and redirect pc to lr (x30) so the hooked
 * function body never executes; for spoof-only we only record the
 * intended retval without touching regs[0] at entry (touching regs[0] at
 * entry would clobber arg0) — full return-time spoof is TODO.
 * ========================================================================= */
static void *g_dbg_except_addr = 0;
static int g_dbg_hooked = 0;

/* Per-hit printk cap: a hot hook fires 100k+/sec; an uncapped pr_info
 * from debug context storms the console lock and hangs/panics the
 * phone (observed). All per-hit logs go through this (first 32 per
 * boot); counters (hits) and the event ring stay exact. */
static int kf_log_n = 0;
#define KF_LOG_CAP 32

static void before_do_debug(hook_fargs6_t *args, void *udata);
static void after_do_debug(hook_fargs6_t *args, void *udata);

static void before_do_debug(hook_fargs6_t *args, void *udata)
{
    struct pt_regs *regs;
    unsigned int esr, ec;
    pid_t tgid;
    (void)udata;

    tgid = get_current_tgid();
    if (!target_is_current(tgid))
        return;

    /* args HW layout (proven on-device via DIAG): args[0] = fault address
     * scalar, args[1] = esr, args[2] = pt_regs *. There is NO valid
     * fallback: args[0] is an integer, dereferencing it as pt_regs would
     * panic the kernel. F3: probe before ANY deref — is_bad_address
     * proves range, not mappedness; a stale/freed regs pointer faults
     * here inside debug context (nested-debug panic). */
    regs = (struct pt_regs *)(uintptr_t)args->args[2];
    if (!regs || is_bad_address(regs))
        return;
    if (p_probe_kernel_read) {
        struct pt_regs tmp;
        if (p_probe_kernel_read(&tmp, regs, sizeof(tmp)) != 0)
            return;
    }
    esr = (unsigned int)args->args[1];
    ec = (esr >> 26) & 0x3FU;

    /* v2.8.1 DIAG: log any debug EC that is NOT our BRK (0x3C) or step
     * (0x32/0x33) — a HW-breakpoint exception (EC 0x34/0x35) arriving
     * here proves the exception reaches EL1 and perf drops our event.
     * Capped; do NOT consume (leave kernel handling intact). */
    if (ec != KF_ESR_EC_BRK && ec != KF_ESR_EC_STEP_LOW &&
        ec != KF_ESR_EC_STEP_CUR) {
        static int dbg_ec_n = 0;
        if (dbg_ec_n < 64) {
            dbg_ec_n++;
            pr_info("[kfrida] DBG-EC ec=0x%x esr=0x%x pc=0x%llx tgid=%d\n",
                    ec, esr, (unsigned long long)regs->pc, (int)tgid);
        }
    }

    if (ec == KF_ESR_EC_STEP_LOW || ec == KF_ESR_EC_STEP_CUR) {
        /* XOL step completion: redirect back to vaddr+4 */
        uint64_t pc = regs->pc;
        if (kf_log_n < KF_LOG_CAP) {
            kf_log_n++;
            pr_info("[kfrida] STEP_EXC pc=0x%llx xol_base=0x%llx\n",
                    (unsigned long long)pc, (unsigned long long)g_xol_base);
        }
        for (int i = 0; i < MAX_HW_HOOKS; i++) {
            if (g_hw_rules[i].active && g_xol_base) {
                uint64_t slot_start = kf_xol_slot(i);
                if (pc >= slot_start && pc <= slot_start + 8) {
                    /* S1: shade (Q-alias) hooks resume the P-side VA,
                     * not Q directly. The P fetch re-traps (UXN) and
                     * rides the trace-verified kfshade redirect into Q.
                     * Direct Q resume died silently every time (SIGSEGV
                     * ~40-100ms later, no tombstone); the P+redirect
                     * path is the proven one. Classic hooks (paddr=0)
                     * resume vaddr+4 exactly as before. */
                    uint64_t rbase = g_hw_rules[i].paddr ?
                                     g_hw_rules[i].paddr :
                                     g_hw_rules[i].vaddr;
                    pr_info("[kfrida] XOL step done slot=%d pc=0x%llx -> 0x%llx\n",
                            i, (unsigned long long)pc,
                            (unsigned long long)(rbase + 4));
                    regs->pc = rbase + 4;
                    p_user_disable_single_step((void *)current);
                    regs->pstate &= ~KF_PSTATE_SS_BIT;
                    args->skip_origin = 1;
                    args->ret = 0;
                    return;
                }
            }
        }
        if (kf_log_n < KF_LOG_CAP) {
            kf_log_n++;
            pr_info("[kfrida] UNMATCHED STEP pc=0x%llx, not ours: passing through\n",
                    (unsigned long long)pc);
        }
        /* Not our XOL slot (foreign debugger/ptrace step or stray):
         * do NOT consume. Disabling SS / skipping origin here would
         * swallow legitimate single-step exceptions. */
        return;
    }

    if (ec != KF_ESR_EC_BRK)
        return;
    {
        /* NOTE: ESR.ISS for AArch64 BRK carries the comment in bits
         * [15:0] directly (NOT the instruction-encoding position
         * [20:5] — that off-by-shift cost us a whole debug cycle). */
        unsigned int imm = esr & 0xFFFFU;
        int slot = (int)imm - KF_BRK_IMM_BASE;
        struct hw_rule *r;
        uint64_t pc, x0, x1, x2, x3, lr;
        if (slot < 0 || slot >= MAX_HW_HOOKS)
            return; /* somebody else's BRK */
        r = &g_hw_rules[slot];
        pc = regs->pc;
        if (r->magic != KF_RULE_MAGIC) {
            /* Rule memory corrupted (or wild slot): NEVER trust vaddr/
             * orig/skip below. Loud + contained: step over once. */
            pr_info("[kfrida] RULE CORRUPT slot=%d magic=0x%x active=%d vaddr=0x%llx pc=0x%llx\n",
                    slot, r->magic, r->active,
                    (unsigned long long)r->vaddr, (unsigned long long)pc);
            if (r->vaddr == pc) {
                regs->pc = pc + 4;
                args->skip_origin = 1;
                args->ret = 0;
            }
            return;
        }
        if (!r->active || r->vaddr != pc) {
            /* Safety: our BRK with no live rule (unhooked, or stale
             * patch). The hook transit swallows the origin on this
             * kernel, so returning would re-execute the BRK in a
             * SILENT infinite loop (100% CPU + heat, no logs). Step over
             * it instead: loud, bounded, one-time. (Skips the original
             * instruction too — the hook is broken anyway at this point;
             * a crash here is preferable to a silent spin.) */
            if (r->vaddr == pc && r->orig_insn) {
                pr_info("[kfrida] STALE BRK at 0x%llx (no live rule), stepping over\n",
                        (unsigned long long)pc);
                regs->pc = pc + 4;
                args->skip_origin = 1;
                args->ret = 0;
            }
            return;
        }

        /* Capture x0-x3 always (x4-x7 shape nargs bookkeeping only). */
        x0 = regs->regs[0];
        x1 = regs->regs[1];
        x2 = regs->regs[2];
        x3 = regs->regs[3];
        lr = regs->regs[30];
        (void)r->nargs;

        r->hits++;
        push_func_enter(tgid, pc, x0, x1, x2, x3, lr, "call");
        if (kf_log_n < KF_LOG_CAP) {
            kf_log_n++;
            pr_info("[kfrida] FUNC_ENTER addr=0x%llx x0=0x%llx lr=0x%llx [tgid: %d] hits=%llu skip=%d spoof=%ld\n",
                    (unsigned long long)pc, (unsigned long long)x0,
                    (unsigned long long)lr, (int)tgid, (unsigned long long)r->hits,
                    r->skip_origin, r->spoof_retval);
        }

        /* From here on the exception is OURS: consume it so the kernel's
         * own BRK handling (SIGTRAP) never runs. */
        args->skip_origin = 1;
        args->ret = 0;

        if (r->skip_origin) {
            regs->regs[0] = (uint64_t)r->spoof_retval;
            regs->pc = lr;
            push_func_leave(tgid, pc, r->spoof_retval);
            if (kf_log_n < KF_LOG_CAP) {
                kf_log_n++;
                pr_info("[kfrida] FUNC skip applied at 0x%llx, ret=%ld\n",
                        (unsigned long long)pc, r->spoof_retval);
            }
            return;
        }
        if (r->spoof_retval != 0) {
            /* Spoof-only: record intended retval now; regs untouched. */
            push_func_leave(tgid, pc, r->spoof_retval);
        }

        if (kf_is_simulated((enum kf_cls)r->cls)) {
            /* Simulated instruction: execute math directly in regs, zero stepping! */
            kf_simulate((enum kf_cls)r->cls, r->orig_insn, pc, regs->regs, &regs->pc);
            return;
        }

        /* Trace path for STRAIGHT: redirect to the XOL slot holding the original
         * insn and single-step it there. */
        regs->pc = kf_xol_slot(slot);
        p_user_enable_single_step((void *)current);
        regs->pstate |= KF_PSTATE_SS_BIT;
    }
}

static void after_do_debug(hook_fargs6_t *args, void *udata)
{
    (void)args;
    (void)udata;
}

static void dbg_hook_ensure(void)
{
    if (g_dbg_hooked || !g_dbg_except_addr)
        return;
    {
        hook_err_t err = hook_wrap(g_dbg_except_addr, 3,
                                   (void *)before_do_debug,
                                   (void *)after_do_debug, 0);
        if (!err) {
            g_dbg_hooked = 1;
            pr_info("[kfrida] hooked do_debug_exception at %p\n", g_dbg_except_addr);
        } else {
            pr_info("[kfrida] hook_wrap(do_debug_exception) failed: %d\n", (int)err);
        }
    }
}

static void dbg_hook_remove(void)
{
    if (!g_dbg_hooked || !g_dbg_except_addr)
        return;
    hook_unwrap(g_dbg_except_addr, (void *)before_do_debug, (void *)after_do_debug);
    g_dbg_hooked = 0;
}

/* do_page_fault tracer REMOVED (was pf_trace): wrapping the hottest
 * kernel fault path on a kernel whose wrap machinery already BUGs
 * (traps.c:543 boot-loop, no our code loaded) is not worth the datum.
 * Post-mortem init-log scraping ("Untracked pid ... signal 11") gives
 * the death timing with zero added wrap risk. */

static void before_syscall(hook_fargs6_t *args, void *udata);
static void after_syscall(hook_fargs6_t *args, void *udata);

static struct sc_rule *find_rule(int nr)
{
    for (int i = 0; i < MAX_SC_HOOKS; i++) {
        if (g_sc_rules[i].active && g_sc_rules[i].nr == nr)
            return &g_sc_rules[i];
    }
    return NULL;
}

static void before_syscall(hook_fargs6_t *args, void *udata)
{
    pid_t tgid = get_current_tgid();
    if (!target_is_current(tgid))
        return;

    int nr = (int)(uintptr_t)udata;
    uint64_t a0 = syscall_argn(args, 0);
    uint64_t a1 = syscall_argn(args, 1);
    uint64_t a2 = syscall_argn(args, 2);

    char note[32] = {0};

    if (nr == __NR_openat) {
        char path[32] = {0};
        const char __user *filename = (const char __user *)a1;
        compat_strncpy_from_user(path, filename, sizeof(path) - 1);
        k_strncpy(note, path, sizeof(note));
        pr_info("[kfrida] onEnter openat(dfd=%d, path=\"%s\", flags=0x%llx) [tgid: %d]\n",
                (int)a0, path, a2, (int)tgid);
    } else if (nr == __NR_kill || nr == __NR_tkill || nr == __NR_tgkill) {
        /* Kill family: log signal number + userspace caller LR so a
         * self-destruct attempt hands us the wrapper address.
         * (For syscall hooks KP stores user pt_regs in fargs->args[0].)
         * F2: probe before deref — args[0] may be a scalar on some
         * KP/kernel combos, and a raw deref is an el1_da panic. */
        struct pt_regs *ur = (struct pt_regs *)(uintptr_t)args->args[0];
        uint64_t clr = 0;
        if (ur && !is_bad_address(ur) && p_probe_kernel_read) {
            struct pt_regs tmp;
            if (p_probe_kernel_read(&tmp, ur, sizeof(tmp)) == 0)
                clr = tmp.regs[30];
        }
        /* Signal is regs[1] for kill/tkill (2-arg), regs[2] for tgkill. */
        uint64_t ksig = (nr == __NR_tgkill) ? a2 : a1;
        k_strncpy(note, "kill", sizeof(note));
        pr_info("[kfrida] onEnter syscall %d(a0=0x%llx, a1=0x%llx, sig=%llu) clr=0x%llx [tgid: %d]\n",
                nr, a0, a1, ksig, clr, (int)tgid);
    } else {
        k_strncpy(note, "call", sizeof(note));
        pr_info("[kfrida] onEnter syscall %d(0x%llx, 0x%llx) [tgid: %d]\n", nr, a0, a1, (int)tgid);
    }

    push_event(KFRIDA_EVENT_ENTER, nr, tgid, a0, a1, 0, note);

    struct sc_rule *r = find_rule(nr);
    if (r && r->skip_origin) {
        args->skip_origin = 1;
        args->ret = (uint64_t)r->spoof_retval;
        pr_info("[kfrida] skip_origin applied to syscall %d, retval=%ld\n", nr, r->spoof_retval);
    }
}

static void after_syscall(hook_fargs6_t *args, void *udata)
{
    pid_t tgid = get_current_tgid();
    if (!target_is_current(tgid))
        return;

    int nr = (int)(uintptr_t)udata;
    long retval = (long)args->ret;

    struct sc_rule *r = find_rule(nr);
    if (r && !r->skip_origin && r->spoof_retval != 0) {
        args->ret = (uint64_t)r->spoof_retval;
        retval = r->spoof_retval;
    }

    pr_info("[kfrida] onLeave syscall %d -> ret=%ld [tgid: %d]\n", nr, retval, (int)tgid);
    push_event(KFRIDA_EVENT_LEAVE, nr, tgid, 0, 0, retval, "leave");
}

static int install_syscall_hook(int nr, int narg)
{
    int slot = -1;
    for (int i = 0; i < MAX_SC_HOOKS; i++) {
        if (g_sc_rules[i].active && g_sc_rules[i].nr == nr)
            return 0;
        if (!g_sc_rules[i].active && slot == -1)
            slot = i;
    }
    if (slot == -1) return -1;

    hook_err_t err = fp_hook_syscalln(nr, narg, before_syscall, after_syscall, (void *)(uintptr_t)nr);
    if (err) {
        err = inline_hook_syscalln(nr, narg, before_syscall, after_syscall, (void *)(uintptr_t)nr);
    }
    if (err) return err;

    g_sc_rules[slot].nr = nr;
    g_sc_rules[slot].narg = narg;
    g_sc_rules[slot].active = 1;
    g_sc_rules[slot].skip_origin = 0;
    g_sc_rules[slot].spoof_retval = 0;
    return 0;
}

static void remove_syscall_hook(int nr)
{
    for (int i = 0; i < MAX_SC_HOOKS; i++) {
        if (g_sc_rules[i].active && g_sc_rules[i].nr == nr) {
            fp_unhook_syscalln(nr, before_syscall, after_syscall);
            inline_unhook_syscalln(nr, before_syscall, after_syscall);
            g_sc_rules[i].active = 0;
            break;
        }
    }
}

static void remove_all_syscall_hooks(void)
{
    for (int i = 0; i < MAX_SC_HOOKS; i++) {
        if (g_sc_rules[i].active) {
            fp_unhook_syscalln(g_sc_rules[i].nr, before_syscall, after_syscall);
            inline_unhook_syscalln(g_sc_rules[i].nr, before_syscall, after_syscall);
            g_sc_rules[i].active = 0;
        }
    }
}

/* =========================================================================
 * KPM_CTL0 Control Protocol Dispatcher
 * ========================================================================= */
static long kfrida_control0(const char *args, char *__user out_msg, int outlen)
{
    char resp[512];
    k_memset(resp, 0, sizeof(resp));

    if (!args || !*args) {
        k_strncpy(resp, "ERR: empty command\n", sizeof(resp));
        goto send_resp;
    }

    if (!k_strncmp(args, "attach ", 7)) {
        long pid = k_strtol(args + 7);
        if (pid <= 0) {
            k_strncpy(resp, "ERR: invalid pid\n", sizeof(resp));
        } else {
            /* H2: refuse dead pids instead of success-lying (which
             * downgrades matching to tgid-only and hijacks recycled
             * pids). H4/H5: a switch implies detach-cleanup first so
             * the old target keeps no orphaned BRKs/perf/syscalls. */
            void *ntask = 0;
            if (p_find_get_task_by_vpid) {
                ntask = p_find_get_task_by_vpid((int)pid);
                if (ntask && kf_is_err(ntask))
                    ntask = 0;
            }
            if (!ntask) {
                k_strncpy(resp, "ERR: no such task (dead pid?)\n",
                          sizeof(resp));
            } else {
                /* A TID (non-leader) resolves via find_get_task_by_vpid
                 * but is NOT a valid hook identity: every match compares
                 * against the real TGID and would silently miss. Store
                 * PIDTYPE_TGID resolved from the task itself. */
                pid_t real = (pid_t)pid;
                if (__task_pid_nr_ns)
                    real = __task_pid_nr_ns((struct task_struct *)ntask,
                                            PIDTYPE_TGID, 0);
                if (real <= 0)
                    real = (pid_t)pid;
                if (p_put_task_struct)
                    p_put_task_struct(ntask);
                if (g_target_tgid != 0 && g_target_tgid != real) {
                    pr_info("[kfrida] attach switch: cleaning previous target %d first\n",
                            (int)g_target_tgid);
                    hw_clear_all_rules();
                    perf_clear_all();
                    remove_all_syscall_hooks();
                    if (g_target_mm && p_mmput)
                        p_mmput(g_target_mm);
                    g_target_mm = 0;
                    g_target_tgid = 0;
                }
                /* #1: release a previous mm pin first — re-attach without
                 * detach would otherwise leak the old mm_users ref. */
                if (g_target_mm && p_mmput)
                    p_mmput(g_target_mm);
                g_target_tgid = real;
            g_target_mm = 0;
            reuse_warned = 0;
            if (p_find_get_task_by_vpid && p_get_task_mm && p_mmput) {
                void *task = p_find_get_task_by_vpid((int)real);
                if (task && !kf_is_err(task)) {
                    g_target_mm = p_get_task_mm(task);
                    if (kf_is_err(g_target_mm))
                        g_target_mm = 0;
                    /* get_task_mm holds an mm_users ref: released on detach.
                     * Without this pin, a recycled pid would inherit hooks. */
                    if (p_put_task_struct)
                        p_put_task_struct(task);
                }
            }
            char nbuf[32];
            k_ltoa(real, nbuf);
            k_strncpy(resp, "OK: attached to TGID ", sizeof(resp));
            k_strncat(resp, nbuf, sizeof(resp));
            k_strncat(resp, "\n", sizeof(resp));
            pr_info("[kfrida] attached to TGID %d (requested %ld)\n", (int)real, pid);
            }
        }
    } else if (!k_strcmp(args, "detach")) {
        pid_t old = g_target_tgid;
        /* ORDER MATTERS: restore target .text and unhook while
         * g_target_tgid is still valid (hw_clear_all_rules needs it to
         * find the mm), remove the global debug hook, THEN zero. */
        hw_clear_all_rules();
        perf_clear_all();
        dbg_hook_remove();
        remove_all_syscall_hooks();
        /* L4: MDSCR was enabled system-wide by the first hook_hw; detach
         * leaves no users, so restore now (not only at unload). */
        kf_mdscr_restore_all();
        if (g_target_mm && p_mmput)
            p_mmput(g_target_mm);
        g_target_mm = 0;
        g_target_tgid = 0;

        char nbuf[32];
        k_ltoa(old, nbuf);
        k_strncpy(resp, "OK: detached from TGID ", sizeof(resp));
        k_strncat(resp, nbuf, sizeof(resp));
        k_strncat(resp, "\n", sizeof(resp));
        pr_info("[kfrida] detached from process\n");
    } else if (!k_strncmp(args, "die_watch", 9)) {
        /* Death-watch is OPT-IN (default off): unregister implies
         * synchronize_rcu, which wedges for minutes on sick hardware
         * (caught live in _synchronize_rcu_expedited). "die_watch 1"
         * enables, "die_watch 0" disables (may stall), bare
         * "die_watch" reports state. */
        const char *p = args + 9;
        while (*p == ' ') p++;
        if (*p == '1') {
            kf_die_on();
            k_strncpy(resp, die_nb_on ? "OK: die_watch on\n" : "ERR: die_watch unavailable\n", sizeof(resp));
        } else if (*p == '0') {
            kf_die_off();
            k_strncpy(resp, "OK: die_watch off\n", sizeof(resp));
        } else {
            k_strncpy(resp, die_nb_on ? "die_watch: on\n" : "die_watch: off\n", sizeof(resp));
        }
    } else if (!k_strncmp(args, "hook_sc ", 8)) {
        long nr = k_strtol(args + 8);
        /* arm64 Linux has ~450 syscalls; reject garbage that would make
         * the backend walk out of bounds. */
        if (nr < 0 || nr > 1024) {
            k_strncpy(resp, "ERR: syscall nr out of range\n", sizeof(resp));
            goto send_resp;
        }
        int rc = install_syscall_hook((int)nr, 4);
        if (rc == 0) {
            char nbuf[32];
            k_ltoa(nr, nbuf);
            k_strncpy(resp, "OK: syscall hooked: ", sizeof(resp));
            k_strncat(resp, nbuf, sizeof(resp));
            k_strncat(resp, "\n", sizeof(resp));
            pr_info("[kfrida] installed hook for syscall %ld\n", nr);
        } else {
            k_strncpy(resp, "ERR: failed to hook syscall\n", sizeof(resp));
        }
    } else if (!k_strncmp(args, "unhook_sc ", 10)) {
        long nr = k_strtol(args + 10);
        remove_syscall_hook((int)nr);
        char nbuf[32];
        k_ltoa(nr, nbuf);
        k_strncpy(resp, "OK: syscall unhooked: ", sizeof(resp));
        k_strncat(resp, nbuf, sizeof(resp));
        k_strncat(resp, "\n", sizeof(resp));
    } else if (!k_strncmp(args, "mem_write ", 10)) {
        /* "mem_write <hex_addr> <hexbytes>": patch attached target memory
         * (CTL context: sleepable, access_remote_vm is safe here). */
        const char *p = args + 10;
        uint64_t vaddr = k_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        if (!vaddr || !*p) {
            k_strncpy(resp, "ERR: usage mem_write <hex_addr> <hexbytes>\n", sizeof(resp));
        } else if (g_target_tgid <= 0) {
            k_strncpy(resp, "ERR: no target attached\n", sizeof(resp));
        } else {
            unsigned char buf[64];
            int nbytes = 0;
            int ok = 1;
            while (*p && nbytes < (int)sizeof(buf)) {
                int hi, lo;
                char c0 = *p++;
                if (!*p) { ok = 0; break; } /* odd nibble count */
                {
                    char c1 = *p++;
                    hi = (c0 >= '0' && c0 <= '9') ? c0 - '0' :
                         (c0 >= 'a' && c0 <= 'f') ? c0 - 'a' + 10 :
                         (c0 >= 'A' && c0 <= 'F') ? c0 - 'A' + 10 : -1;
                    lo = (c1 >= '0' && c1 <= '9') ? c1 - '0' :
                         (c1 >= 'a' && c1 <= 'f') ? c1 - 'a' + 10 :
                         (c1 >= 'A' && c1 <= 'F') ? c1 - 'A' + 10 : -1;
                    if (hi < 0 || lo < 0) { ok = 0; break; }
                    buf[nbytes++] = (unsigned char)((hi << 4) | lo);
                }
            }
            if (!ok || nbytes == 0) {
                k_strncpy(resp, "ERR: bad hex bytes (even-length [0-9a-fA-F], max 64 bytes)\n", sizeof(resp));
            } else {
                const char *rest = p;
                while (*rest == ' ' || *rest == '\t' || *rest == '\n' ||
                       *rest == '\r')
                    rest++;
                if (*rest) {
                    k_strncpy(resp, "ERR: hex input exceeds 64 bytes (truncated, write refused)\n", sizeof(resp));
                } else if (!p_find_get_task_by_vpid || !p_access_remote_vm) {
                k_strncpy(resp, "ERR: remote-write API unavailable\n", sizeof(resp));
            } else {
                void *task = p_find_get_task_by_vpid((int)g_target_tgid);
                if (!task || kf_is_err(task)) {
                    k_strncpy(resp, "ERR: target task gone\n", sizeof(resp));
                } else {
                    void *mm = hw_target_mm(task);
                    int wr = (mm) ? p_access_remote_vm(
                        mm, (unsigned long)vaddr, buf, nbytes,
                        KF_FOLL_WRITE | KF_FOLL_FORCE) : -1;
                    hw_release_mm(mm);
                    if (p_put_task_struct)
                        p_put_task_struct(task);
                    if (wr <= 0) {
                        k_strncpy(resp, "ERR: remote write failed\n", sizeof(resp));
                    } else {
                        char hbuf[32], nbuf2[32];
                        k_utoa_hex(vaddr, hbuf);
                        k_ltoa(wr, nbuf2);
                        k_strncpy(resp, "OK: wrote ", sizeof(resp));
                        k_strncat(resp, nbuf2, sizeof(resp));
                        k_strncat(resp, " bytes at ", sizeof(resp));
                        k_strncat(resp, hbuf, sizeof(resp));
                        k_strncat(resp, "\n", sizeof(resp));
                        pr_info("[kfrida] mem_write %d bytes at 0x%llx [tgid: %d]\n",
                                wr, (unsigned long long)vaddr, (int)g_target_tgid);
                    }
                }
            }
            }
        }
    } else if (!k_strncmp(args, "hook_func ", 10)) {
        /* "hook_func <hex_addr> [nargs]" — nargs defaults to 4. */
        const char *p = args + 10;
        uint64_t vaddr = k_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        int nargs = 4;
        if (*p) {
            nargs = (int)k_parse_num(p);
            if (nargs < 0) nargs = 0;
            if (nargs > 8) nargs = 8;
        }
        if (!vaddr) {
            k_strncpy(resp, "ERR: invalid hex address\n", sizeof(resp));
        } else {
            int slot = hw_arm(vaddr, nargs);
            if (slot == -1) {
                k_strncpy(resp, "ERR: hw slots full\n", sizeof(resp));
            } else if (slot == -2) {
                k_strncpy(resp, "ERR: kernel refused hw breakpoint (remote patch failed)\n", sizeof(resp));
            } else if (slot == -3) {
                k_strncpy(resp, "ERR: first instruction not XOL-safe (branch/pc-rel/PAC/atomic/SIMD?)\n", sizeof(resp));
            } else {
                char hbuf[32];
                k_utoa_hex(vaddr, hbuf);
                k_strncpy(resp, "OK: armed hw breakpoint at ", sizeof(resp));
                k_strncat(resp, hbuf, sizeof(resp));
                k_strncat(resp, "\n", sizeof(resp));
                pr_info("[kfrida] armed HW hook slot %d at 0x%llx nargs=%d\n",
                        slot, (unsigned long long)vaddr, nargs);
            }
        }
    } else if (!k_strncmp(args, "hook_q ", 7)) {
        /* Shade (Q-alias) hook: "hook_q <p_hex> <q_hex> [nargs]".
         * Sample orig at P (stays pristine for the scanner), plant the
         * BRK at Q (the executable alias the UXN redirect serves).
         * Requires a kfshade shade-arm on P->Q first so fetch reaches Q. */
        const char *p = args + 7;
        uint64_t paddr = k_strtoull_hex(p);
        uint64_t qaddr = 0;
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        qaddr = k_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        int nargs = 4;
        if (*p) {
            nargs = (int)k_parse_num(p);
            if (nargs < 0) nargs = 0;
            if (nargs > 8) nargs = 8;
        }
        if (!paddr || !qaddr) {
            k_strncpy(resp, "ERR: usage hook_q <p_hex> <q_hex> [nargs]\n", sizeof(resp));
        } else {
            int slot = hw_arm_q(paddr, qaddr, nargs);
            if (slot == -1) {
                k_strncpy(resp, "ERR: hw slots full\n", sizeof(resp));
            } else if (slot == -2) {
                k_strncpy(resp, "ERR: kernel refused hw breakpoint (remote patch failed)\n", sizeof(resp));
            } else if (slot == -3) {
                k_strncpy(resp, "ERR: first instruction not XOL-safe (branch/pc-rel/PAC/atomic/SIMD?)\n", sizeof(resp));
            } else {
                char hbuf[32];
                k_utoa_hex(qaddr, hbuf);
                k_strncpy(resp, "OK: armed shade hook slot at Q ", sizeof(resp));
                k_strncat(resp, hbuf, sizeof(resp));
                k_strncat(resp, "\n", sizeof(resp));
                pr_info("[kfrida] armed SHADE hook slot %d P=0x%llx Q=0x%llx nargs=%d\n",
                        slot, (unsigned long long)paddr,
                        (unsigned long long)qaddr, nargs);
            }
        }
    } else if (!k_strncmp(args, "hook_hw ", 8)) {
        /* TRUE hardware breakpoint (v3): CPU debug register via the
         * kernel hw_breakpoint core. Zero target .text modification —
         * the Appdome-safe path. "hook_hw <hex_addr> [nargs]". */
        const char *p = args + 8;
        uint64_t vaddr = k_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        int nargs = 4;
        if (*p) {
            nargs = (int)k_parse_num(p);
            if (nargs < 0) nargs = 0;
            if (nargs > 8) nargs = 8;
        }
        if (!vaddr) {
            k_strncpy(resp, "ERR: invalid hex address\n", sizeof(resp));
        } else {
            int slot = perf_arm(vaddr, nargs);
            if (slot == -1) {
                k_strncpy(resp, "ERR: perf-bp slots full\n", sizeof(resp));
            } else if (slot == -2) {
                k_strncpy(resp, "ERR: perf hw breakpoint failed (see dmesg)\n", sizeof(resp));
            } else {
                char hbuf[32];
                k_utoa_hex(vaddr, hbuf);
                k_strncpy(resp, "OK: armed perf-bp at ", sizeof(resp));
                k_strncat(resp, hbuf, sizeof(resp));
                k_strncat(resp, "\n", sizeof(resp));
                pr_info("[kfrida] armed PERF-BP slot %d at 0x%llx nargs=%d\n",
                        slot, (unsigned long long)vaddr, nargs);
            }
        }
    } else if (!k_strncmp(args, "unhook_func ", 12)) {
        uint64_t vaddr = k_strtoull_hex(args + 12);
        if (!vaddr) {
            k_strncpy(resp, "ERR: invalid hex address\n", sizeof(resp));
        } else {
            /* U2: try BOTH engines, no short-circuit — a VA armed via
             * hook_func AND hook_hw must release both, else the perf
             * slot (task ref + live event + debug register) leaks. */
            int r1 = hw_unarm(vaddr);
            int r2 = perf_unarm(vaddr);
            if (r1 == 0 || r2 == 0) {
                char hbuf[32];
                k_utoa_hex(vaddr, hbuf);
                k_strncpy(resp, "OK: unhooked hw breakpoint at ", sizeof(resp));
                k_strncat(resp, hbuf, sizeof(resp));
                k_strncat(resp, "\n", sizeof(resp));
                pr_info("[kfrida] unhooked HW hook at 0x%llx\n", (unsigned long long)vaddr);
            } else {
                k_strncpy(resp, "ERR: hw address not hooked\n", sizeof(resp));
            }
        }
    } else if (!k_strncmp(args, "spoof_func ", 11)) {
        const char *p = args + 11;
        uint64_t vaddr = k_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        long val = k_parse_num(p);
        struct hw_rule *r = hw_find_rule(vaddr);
        if (!r) {
            k_strncpy(resp, "ERR: hw address not hooked\n", sizeof(resp));
        } else {
            r->spoof_retval = val;
            k_strncpy(resp, "OK: spoof return value set\n", sizeof(resp));
        }
    } else if (!k_strncmp(args, "skip_func ", 10)) {
        const char *p = args + 10;
        uint64_t vaddr = k_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        long val = k_parse_num(p);
        struct hw_rule *r = hw_find_rule(vaddr);
        if (!r) {
            k_strncpy(resp, "ERR: hw address not hooked\n", sizeof(resp));
        } else {
            r->skip_origin = 1;
            r->spoof_retval = val;
            k_strncpy(resp, "OK: skip origin enabled\n", sizeof(resp));
        }
    } else if (!k_strcmp(args, "list_hw")) {
        int any = 0;
        k_strncpy(resp, "", sizeof(resp));
        for (int i = 0; i < MAX_HW_HOOKS; i++) {
            if (!g_hw_rules[i].active) continue;
            any = 1;
            char abuf[32], hbuf[32], sbuf[32], kbuf[32], ibuf[32];
            k_ltoa(i, ibuf);
            k_utoa_hex(g_hw_rules[i].vaddr, abuf);
            k_ltoa((long)g_hw_rules[i].hits, hbuf);
            k_ltoa(g_hw_rules[i].spoof_retval, sbuf);
            k_ltoa(g_hw_rules[i].skip_origin, kbuf);
            k_strncat(resp, "HW ", sizeof(resp));
            k_strncat(resp, ibuf, sizeof(resp));
            k_strncat(resp, ": ", sizeof(resp));
            k_strncat(resp, abuf, sizeof(resp));
            k_strncat(resp, " hits=", sizeof(resp));
            k_strncat(resp, hbuf, sizeof(resp));
            k_strncat(resp, " spoof=", sizeof(resp));
            k_strncat(resp, sbuf, sizeof(resp));
            k_strncat(resp, " skip=", sizeof(resp));
            k_strncat(resp, kbuf, sizeof(resp));
            k_strncat(resp, "\n", sizeof(resp));
        }
        if (!any) {
            k_strncpy(resp, "HW: (none)\n", sizeof(resp));
        }
        for (int i = 0; i < MAX_PERF_BP; i++) {
            if (!g_perf_bp[i].active) continue;
            char abuf[32], hbuf[32], ibuf[32], nbuf[32];
            k_ltoa(i, ibuf);
            k_utoa_hex(g_perf_bp[i].vaddr, abuf);
            k_ltoa((long)g_perf_bp[i].hits, hbuf);
            k_ltoa(g_perf_bp[i].nargs, nbuf);
            k_strncat(resp, "PERF-BP ", sizeof(resp));
            k_strncat(resp, ibuf, sizeof(resp));
            k_strncat(resp, ": ", sizeof(resp));
            k_strncat(resp, abuf, sizeof(resp));
            k_strncat(resp, " hits=", sizeof(resp));
            k_strncat(resp, hbuf, sizeof(resp));
            k_strncat(resp, " nargs=", sizeof(resp));
            k_strncat(resp, nbuf, sizeof(resp));
            k_strncat(resp, "\n", sizeof(resp));
        }
    } else if (!k_strncmp(args, "spoof_ret ", 10)) {
        const char *p = args + 10;
        long nr = k_strtol(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        long val = k_strtol(p);

        struct sc_rule *r = find_rule((int)nr);
        if (!r) {
            k_strncpy(resp, "ERR: syscall not hooked\n", sizeof(resp));
        } else {
            r->spoof_retval = val;
            k_strncpy(resp, "OK: spoof return value set\n", sizeof(resp));
        }
    } else if (!k_strncmp(args, "skip_call ", 10)) {
        const char *p = args + 10;
        long nr = k_strtol(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        long val = k_strtol(p);

        struct sc_rule *r = find_rule((int)nr);
        if (!r) {
            k_strncpy(resp, "ERR: syscall not hooked\n", sizeof(resp));
        } else {
            r->skip_origin = 1;
            r->spoof_retval = val;
            k_strncpy(resp, "OK: skip origin enabled\n", sizeof(resp));
        }
    } else if (!k_strcmp(args, "poll_events")) {
        int count = 0;
        k_strncpy(resp, "EVENTS:\n", sizeof(resp));
        /* BUGFIX: single-load tail. The old code re-loaded kf_ring_tail()
         * inside the loop after comparing it in the while condition; a
         * producer (overflow-drop path) advancing tail between the two
         * loads made the consumer read a slot being overwritten. */
        uint32_t tail = kf_ring_tail();
        while (tail != kf_ring_head() && k_strlen(resp) < 400) {
            /* MPSC: only consume published slots; copy to stack BEFORE
             * advancing tail, then revalidate seq (a producer that
             * overwrote mid-copy changes it — drop the torn copy). */
            uint32_t s0;
            struct kfrida_event cev;
            struct kfrida_event *ev = &cev;
            if (!__atomic_load_n(&g_ev_ready[tail], __ATOMIC_ACQUIRE))
                break;
            s0 = __atomic_load_n(&g_ev_seq[tail], __ATOMIC_ACQUIRE);
            cev = g_events[tail];
            if (__atomic_load_n(&g_ev_seq[tail], __ATOMIC_ACQUIRE) != s0) {
                __atomic_store_n(&g_ev_ready[tail], 0, __ATOMIC_RELAXED);
                kf_ring_set_tail((tail + 1) % EVENT_RING_SIZE);
                tail = (tail + 1) % EVENT_RING_SIZE;
                continue;
            }
            __atomic_store_n(&g_ev_ready[tail], 0, __ATOMIC_RELAXED);
            kf_ring_set_tail((tail + 1) % EVENT_RING_SIZE);
            tail = (tail + 1) % EVENT_RING_SIZE;
            count++;

            if (ev->type == KFRIDA_EVENT_FUNC_ENTER) {
                char abuf[32], b0[32], b1[32], b2[32], b3[32], lbuf[32], tbuf[32];
                k_utoa_hex(ev->func_addr, abuf);
                k_utoa_hex(ev->fx0, b0);
                k_utoa_hex(ev->fx1, b1);
                k_utoa_hex(ev->fx2, b2);
                k_utoa_hex(ev->fx3, b3);
                k_utoa_hex(ev->flr, lbuf);
                k_ltoa(ev->tgid, tbuf);
                k_strncat(resp, "FUNC_ENTER addr=", sizeof(resp));
                k_strncat(resp, abuf, sizeof(resp));
                k_strncat(resp, " x0=", sizeof(resp));
                k_strncat(resp, b0, sizeof(resp));
                k_strncat(resp, " x1=", sizeof(resp));
                k_strncat(resp, b1, sizeof(resp));
                k_strncat(resp, " x2=", sizeof(resp));
                k_strncat(resp, b2, sizeof(resp));
                k_strncat(resp, " x3=", sizeof(resp));
                k_strncat(resp, b3, sizeof(resp));
                k_strncat(resp, " lr=", sizeof(resp));
                k_strncat(resp, lbuf, sizeof(resp));
                k_strncat(resp, " tgid=", sizeof(resp));
                k_strncat(resp, tbuf, sizeof(resp));
                k_strncat(resp, " note=", sizeof(resp));
                k_strncat(resp, ev->note, sizeof(resp));
                k_strncat(resp, "\n", sizeof(resp));
            } else if (ev->type == KFRIDA_EVENT_FUNC_LEAVE) {
                char abuf[32], rbuf[32], tbuf[32];
                k_utoa_hex(ev->func_addr, abuf);
                k_utoa_hex((uint64_t)ev->retval, rbuf);
                k_ltoa(ev->tgid, tbuf);
                k_strncat(resp, "FUNC_LEAVE addr=", sizeof(resp));
                k_strncat(resp, abuf, sizeof(resp));
                k_strncat(resp, " ret=", sizeof(resp));
                k_strncat(resp, rbuf, sizeof(resp));
                k_strncat(resp, " tgid=", sizeof(resp));
                k_strncat(resp, tbuf, sizeof(resp));
                k_strncat(resp, "\n", sizeof(resp));
            } else {
                char sbuf[32];
                k_ltoa(ev->sc_nr, sbuf);
                k_strncat(resp, ev->type == KFRIDA_EVENT_ENTER ? "ENTER sc=" : "LEAVE sc=", sizeof(resp));
                k_strncat(resp, sbuf, sizeof(resp));
                k_strncat(resp, " note=", sizeof(resp));
                k_strncat(resp, ev->note, sizeof(resp));
                k_strncat(resp, "\n", sizeof(resp));
            }
        }
        if (count == 0) {
            k_strncpy(resp, "NO_EVENTS\n", sizeof(resp));
        }
    } else if (!k_strcmp(args, "bpinfo")) {
        /* EL1-true hardware debug capability readout (EL0 reads of the
         * ID regs may be emulated/sanitized by the kernel, so do it here).
         * ID_AA64DFR0: BRPs = bits[15:12], WRPs = bits[23:20].
         * MDSCR_EL1: MDE = bit15 (monitor debug exceptions for breakpoints). */
        uint64_t dfr0 = 0, mdscr = 0, bcr0 = 0, ttbr0 = 0, ttbr1 = 0;
        char dbuf[32], mbuf[32], cbuf[32], t0buf[32], t1buf[32];
        __asm__ volatile("mrs %0, ID_AA64DFR0_EL1" : "=r"(dfr0));
        __asm__ volatile("mrs %0, MDSCR_EL1" : "=r"(mdscr));
        __asm__ volatile("mrs %0, dbgbcr0_el1" : "=r"(bcr0));
        __asm__ volatile("mrs %0, TTBR0_EL1" : "=r"(ttbr0));
        __asm__ volatile("mrs %0, TTBR1_EL1" : "=r"(ttbr1));
        k_utoa_hex(dfr0, dbuf);
        k_utoa_hex(mdscr, mbuf);
        k_utoa_hex(bcr0, cbuf);
        k_utoa_hex(ttbr0, t0buf);
        k_utoa_hex(ttbr1, t1buf);
        k_strncpy(resp, "BPINFO dfr0=", sizeof(resp));
        k_strncat(resp, dbuf, sizeof(resp));
        k_strncat(resp, " mdscr=", sizeof(resp));
        k_strncat(resp, mbuf, sizeof(resp));
        k_strncat(resp, " bcr0=", sizeof(resp));
        k_strncat(resp, cbuf, sizeof(resp));
        k_strncat(resp, " ttbr0=", sizeof(resp));
        k_strncat(resp, t0buf, sizeof(resp));
        k_strncat(resp, " ttbr1=", sizeof(resp));
        k_strncat(resp, t1buf, sizeof(resp));
        k_strncat(resp, "\n", sizeof(resp));
        pr_info("[kfrida] BPINFO dfr0=0x%llx mdscr=0x%llx bcr0=0x%llx ttbr0=0x%llx ttbr1=0x%llx\n",
                (unsigned long long)dfr0, (unsigned long long)mdscr,
                (unsigned long long)bcr0, (unsigned long long)ttbr0,
                (unsigned long long)ttbr1);
    } else if (!k_strcmp(args, "hwb_regs")) {
        /* Snapshot DBGBVR/BCR on all CPUs (read-only). */
        int i, j;
        if (!p_on_each_cpu) {
            k_strncpy(resp, "ERR: no on_each_cpu\n", sizeof(resp));
        } else {
            for (i = 0; i < KF_MAX_CPUS; i++)
                for (j = 0; j < 6; j++)
                    g_hwb_bvr[i][j] = g_hwb_bcr[i][j] = 0;
            p_on_each_cpu(kf_hwb_ipi_read, 0, 1);
            for (i = 0; i < KF_MAX_CPUS; i++) {
                pr_info("[kfrida] HWB cpu%d BVR=%llx,%llx,%llx,%llx,%llx,%llx BCR=%llx,%llx,%llx,%llx,%llx,%llx\n",
                        i,
                        (unsigned long long)g_hwb_bvr[i][0],
                        (unsigned long long)g_hwb_bvr[i][1],
                        (unsigned long long)g_hwb_bvr[i][2],
                        (unsigned long long)g_hwb_bvr[i][3],
                        (unsigned long long)g_hwb_bvr[i][4],
                        (unsigned long long)g_hwb_bvr[i][5],
                        (unsigned long long)g_hwb_bcr[i][0],
                        (unsigned long long)g_hwb_bcr[i][1],
                        (unsigned long long)g_hwb_bcr[i][2],
                        (unsigned long long)g_hwb_bcr[i][3],
                        (unsigned long long)g_hwb_bcr[i][4],
                        (unsigned long long)g_hwb_bcr[i][5]);
            }
            k_strncpy(resp, "OK: hwb_regs dumped to dmesg\n", sizeof(resp));
        }
    } else if (!k_strncmp(args, "selftest", 8)) {
        /* Validate p_probe_kernel_write against a kernel buffer in
         * sleepable CTL context (distinguishes bogus pointer (e.g. weak
         * alias) from context-specific faults). */
        static uint32_t kf_selftest_buf = 0;
        uint32_t wv = 0xA5A55A5AU, rv = 0;
        int prc = -9999;
        if (p_probe_kernel_write)
            prc = p_probe_kernel_write(&kf_selftest_buf, &wv, 4);
        rv = kf_selftest_buf;
        {
            char pbuf[32], rbuf[32];
            k_ltoa(prc, pbuf);
            k_utoa_hex(rv, rbuf);
            k_strncpy(resp, "SELFTEST probe_rc=", sizeof(resp));
            k_strncat(resp, pbuf, sizeof(resp));
            k_strncat(resp, " buf=", sizeof(resp));
            k_strncat(resp, rbuf, sizeof(resp));
            k_strncat(resp, " (want rc=0 buf=0xa5a55a5a)\n", sizeof(resp));
            pr_info("[kfrida] SELFTEST probe_rc=%d buf=0x%x\n", prc, rv);
        }
    } else if (!k_strcmp(args, "status")) {
        int sc_count = 0;
        int hw_count = 0;
        int perf_count = 0;
        int slots_x = -999;
        for (int i = 0; i < MAX_SC_HOOKS; i++) if (g_sc_rules[i].active) sc_count++;
        for (int i = 0; i < MAX_HW_HOOKS; i++) if (g_hw_rules[i].active) hw_count++;
        for (int i = 0; i < MAX_PERF_BP; i++) if (g_perf_bp[i].active) perf_count++;
        if (p_hw_breakpoint_slots)
            slots_x = (p_hw_breakpoint_slots(0) << 16) | (p_hw_breakpoint_slots(1) & 0xFFFF);

        char tbuf[32], scbuf[32], hwbuf[32], pbuf[32], xbuf[32];
        k_ltoa(g_target_tgid, tbuf);
        k_ltoa(sc_count, scbuf);
        k_ltoa(hw_count, hwbuf);
        k_ltoa(perf_count, pbuf);
        k_ltoa(slots_x, xbuf);

        k_strncpy(resp, "kFrida v2.8.6 (Online)\n  Target TGID: ", sizeof(resp));
        k_strncat(resp, tbuf, sizeof(resp));
        k_strncat(resp, "\n  Syscall Hooks: ", sizeof(resp));
        k_strncat(resp, scbuf, sizeof(resp));
        k_strncat(resp, "\n  HW Hooks: ", sizeof(resp));
        k_strncat(resp, hwbuf, sizeof(resp));
        k_strncat(resp, "\n  Perf-BP Hooks: ", sizeof(resp));
        k_strncat(resp, pbuf, sizeof(resp));
        k_strncat(resp, "\n  BP Slots Free (X): ", sizeof(resp));
        k_strncat(resp, xbuf, sizeof(resp));
        k_strncat(resp, "\n", sizeof(resp));
    } else {
        k_strncpy(resp, "ERR: unknown command\n", sizeof(resp));
    }

send_resp:
    if (out_msg && outlen > 0) {
        int len = k_strlen(resp);
        if (len >= outlen) len = outlen - 1;
        compat_copy_to_user(out_msg, resp, len + 1);
    }
    return 0;
}

static long kfrida_init(const char *args, const char *event, void *__user reserved)
{
    (void)args;
    (void)event;
    (void)reserved;
    __task_pid_nr_ns = (typeof(__task_pid_nr_ns))kallsyms_lookup_name("__task_pid_nr_ns");
    /* HW-bp engine: resolve the kernel's breakpoint core. If missing,
     * hook_func reports ERR (kernel refused) instead of a silent no-op. */
    p_access_remote_vm =
        (typeof(p_access_remote_vm))kallsyms_lookup_name("access_remote_vm");
    p_get_task_mm =
        (typeof(p_get_task_mm))kallsyms_lookup_name("get_task_mm");
    p_find_get_task_by_vpid =
        (typeof(p_find_get_task_by_vpid))kallsyms_lookup_name("find_get_task_by_vpid");
    p_put_task_struct =
        (typeof(p_put_task_struct))kallsyms_lookup_name("put_task_struct");
    p_mmput =
        (typeof(p_mmput))kallsyms_lookup_name("mmput");
    p_probe_kernel_write =
        (typeof(p_probe_kernel_write))kallsyms_lookup_name("probe_kernel_write");
    p_probe_kernel_read =
        (typeof(p_probe_kernel_read))kallsyms_lookup_name("probe_kernel_read");
    p_probe_user_write =
        (typeof(p_probe_user_write))kallsyms_lookup_name("probe_user_write");
    p_get_cpu =
        (typeof(p_get_cpu))kallsyms_lookup_name("get_cpu");
    p_put_cpu =
        (typeof(p_put_cpu))kallsyms_lookup_name("put_cpu");
    p_vm_mmap =
        (typeof(p_vm_mmap))kallsyms_lookup_name("vm_mmap");
    /* Best-effort I-cache maintenance for exec writes (NULL-safe callers).
     * Resolves on most arm64 kernels; absence just keeps the old
     * copy_to_user_page-only behavior. */
    p_flush_icache_range =
        (typeof(p_flush_icache_range))kallsyms_lookup_name("flush_icache_range");
    p_use_mm_k =
        (typeof(p_use_mm_k))kallsyms_lookup_name("use_mm");
    p_unuse_mm_k =
        (typeof(p_unuse_mm_k))kallsyms_lookup_name("unuse_mm");
    p_kthread_create_on_node =
        (typeof(p_kthread_create_on_node))kallsyms_lookup_name("kthread_create_on_node");
    p_wake_up_process =
        (typeof(p_wake_up_process))kallsyms_lookup_name("wake_up_process");
    p_kthread_stop =
        (typeof(p_kthread_stop))kallsyms_lookup_name("kthread_stop");
    p_schedule =
        (typeof(p_schedule))kallsyms_lookup_name("schedule");
    p_filp_open =
        (typeof(p_filp_open))kallsyms_lookup_name("filp_open");
    p_filp_close =
        (typeof(p_filp_close))kallsyms_lookup_name("filp_close");
    p_user_enable_single_step =
        (typeof(p_user_enable_single_step))kallsyms_lookup_name("user_enable_single_step");
    p_user_disable_single_step =
        (typeof(p_user_disable_single_step))kallsyms_lookup_name("user_disable_single_step");
    p_register_user_hw_bp =
        (typeof(p_register_user_hw_bp))kallsyms_lookup_name("register_user_hw_breakpoint");
    p_unregister_hw_bp =
        (typeof(p_unregister_hw_bp))kallsyms_lookup_name("unregister_hw_breakpoint");
    p_perf_event_enable =
        (typeof(p_perf_event_enable))kallsyms_lookup_name("perf_event_enable");
    p_hw_breakpoint_slots =
        (typeof(p_hw_breakpoint_slots))kallsyms_lookup_name("hw_breakpoint_slots");
    p_on_each_cpu =
        (typeof(p_on_each_cpu))kallsyms_lookup_name("on_each_cpu");
    p_register_die_notifier =
        (typeof(p_register_die_notifier))kallsyms_lookup_name("register_die_notifier");
    p_unregister_die_notifier =
        (typeof(p_unregister_die_notifier))kallsyms_lookup_name("unregister_die_notifier");
    /* #11: register ONLY if unregister also resolved. Otherwise the
     * notifier stays live after module unload -> next die event jumps
     * into freed code -> panic.
     * LAZY (no register at load): unregister_die_notifier implies
     * synchronize_rcu, which wedges unload for 90s+ on loaded/sick
     * hardware (caught live: two tasks parked in
     * _synchronize_rcu_expedited). The notifier is diagnostic-only,
     * so register at attach / unregister at detach (both sleepable
     * CTL, where a stall is visible and attributable); unload keeps
     * its guarded unregister purely as an attached-unload backstop. */
    if (!p_register_die_notifier || !p_unregister_die_notifier) {
        pr_info("[kfrida] DIE notifier unavailable (reg=%p unreg=%p)\n",
                p_register_die_notifier, p_unregister_die_notifier);
    }
    g_dbg_except_addr = (void *)kallsyms_lookup_name("do_debug_exception");
    /* NOTE: no copy_to_user resolution needed — the KPM compat table
     * already provides compat_copy_to_user ("copy_to_user" itself is an
     * arch inline, absent from kallsyms). */
    if (p_access_remote_vm && p_get_task_mm && p_find_get_task_by_vpid &&
        p_vm_mmap && p_use_mm_k && p_unuse_mm_k && p_kthread_create_on_node &&
        p_wake_up_process && p_kthread_stop && p_schedule && p_filp_open &&
        p_user_enable_single_step && p_user_disable_single_step &&
        g_dbg_except_addr) {
        dbg_hook_ensure();
        pr_info("[kfrida] BRK+XOL engine resolved, function hooks live\n");
    }     else {
        pr_info("[kfrida] BRK+XOL engine incomplete (rmvm=%p mm=%p find=%p vmmap=%p usemm=%p kthread=%p/%p/%p sched=%p filp=%p ss=%p/%p dbg=%p), hook_func will fail\n",
                p_access_remote_vm, p_get_task_mm, p_find_get_task_by_vpid,
                p_vm_mmap, p_use_mm_k, p_kthread_create_on_node,
                p_wake_up_process, p_kthread_stop, p_schedule, p_filp_open,
                p_user_enable_single_step, p_user_disable_single_step,
                g_dbg_except_addr);
    }
    if (p_register_user_hw_bp && p_unregister_hw_bp) {
        pr_info("[kfrida] PERF-BP engine resolved (enable=%p smp=%p), hook_hw is live (zero .text writes)\n",
                p_perf_event_enable, p_on_each_cpu);
    } else {
        pr_info("[kfrida] PERF-BP engine incomplete (reg=%p unreg=%p), hook_hw will fail\n",
                p_register_user_hw_bp, p_unregister_hw_bp);
    }
    pr_info("[kfrida] v2.8.6 loaded: Kernel-Level Frida for userspace instrumentation\n");
    return 0;
}

static long kfrida_exit(void *__user reserved)
{
    (void)reserved;
    /* Backstop only: the normal flow unregisters at detach (lazy
     * registration), so this is skipped and unload stays instant.
     * Unloading while attached still pays synchronize_rcu here. */
    kf_die_off();
    remove_all_syscall_hooks();
    /* Order matters (mirrors detach): restore BRK-patched insns BEFORE
     * unwrapping the debug handler, else a thread hitting a live BRK
     * in between takes normal kernel BRK handling (SIGTRAP/crash). */
    hw_clear_all_rules();
    dbg_hook_remove();
    perf_clear_all();
    kf_mdscr_restore_all();
    if (g_target_mm && p_mmput)
        p_mmput(g_target_mm);
    g_target_mm = 0;
    g_target_tgid = 0;
    pr_info("[kfrida] unloaded cleanly, all hooks removed\n");
    return 0;
}

KPM_INIT(kfrida_init);
KPM_CTL0(kfrida_control0);
KPM_EXIT(kfrida_exit);
