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
#include <kallsyms.h>
#include <symbol.h>
#include <linux/printk.h>
/* kprobes.h not in KPM include path — declare what we need directly.
 * struct kprobe layout from include/linux/kprobes.h (4.19).
 * pre_handler: int (*)(struct kprobe *, struct pt_regs *) */
struct pt_regs;
struct kprobe {
    void *addr;
    const char *symbol_name;
    int (*pre_handler)(struct kprobe *, struct pt_regs *);
    void (*post_handler)(struct kprobe *, struct pt_regs *, unsigned long);
    void (*fault_handler)(struct kprobe *, struct pt_regs *, int);
    void *ainsn;
    int flags;
};
extern int register_kprobe(struct kprobe *p);
extern void unregister_kprobe(struct kprobe *p);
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
/* Held reference to the target task_struct. arm64's
 * arch_install_hw_breakpoint() programs debug registers for `current`, so the
 * perf event has to be created from a kthread that borrows the target's mm
 * and names the target task. */
static struct task_struct *g_target_task = 0;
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
    int active;         /* LIVE: the hit path serves this rule */
    int preparing;      /* slot RESERVED for an arm: identity below is
                         * complete and a BRK may already be planted, but
                         * the rule is not live yet. Neither slot
                         * selection nor the address lookups may hand a
                         * reserved (or closing) slot out again. */
    uint64_t vaddr;     /* PATCH site: where the BRK lives (== fault pc) */
    uint64_t paddr;     /* P-side VA for shade (Q-alias) hooks; 0 = classic
                         * hook where patch site == logical address */
    int nargs;
    int skip_origin;
    long spoof_retval;
    uint64_t hits;
    int step_refs;
    int closing;
    uint32_t orig_insn; /* original 32-bit instruction at vaddr */
    uint32_t cls;       /* enum kf_cls: STRAIGHT vs SIM_* */
    /* Per-register GPR writes, applied in the BRK handler BEFORE the instruction
     * at vaddr runs -- so this is what the FUNCTION sees, not what the caller
     * passed. Bit n of write_mask enables write_vals[n], n in 0..3.
     *
     * x0..x3 and not all 31: every real arm64 call signature lives there, and
     * write_vals[31] would be 248 bytes per rule -- 2KB of mostly zeros in a KPM
     * whose size is already 4KB off what the build implies. A fifth register
     * later is 8 bytes.
     *
     * NOT ATOMIC AS A GROUP. Four sequential 64-bit stores, and CTL0 can run while
     * the BRK hit path reads. A trap landing mid-update sees some registers new
     * and some old. Accepted deliberately: a rule is written once at arm time and
     * then observed, and that window is nanoseconds against a CTL0 that runs once.
     * Rewriting a LIVE rule across more than one store is the case to think about
     * first. */
    uint32_t write_mask;
    uint64_t write_vals[4];
    /* The link register from the last BRK hit: the address the CALLER resumes at,
     * which is where the function's return value lands. Stamped on every hit so
     * `write_ret` can arm there without a second arming at the entry.
     *
     * One slot, not one per thread. A rule is per-address and the caller is whatever
     * called last -- for the single-threaded case this is exactly right, and for a
     * multi-threaded caller the LAST hit wins, so `write_ret` rewrites the return of
     * whichever thread called most recently. That is stated rather than hidden: the
     * alternative is a per-thread table, which is the right structure and is not what
     * this is. A caller that needs per-thread returns must arm per-thread. */
    uint64_t captured_lr;
};

static struct hw_rule g_hw_rules[MAX_HW_HOOKS];
static int dbg_hook_ensure(void);
static void dbg_hook_remove(void);
/* Registry + plant primitives, defined below but reached from the
 * exec worker's arbiter (kf_exec_reap) which sits above them. */
static struct hw_rule *hw_find_rule(uint64_t vaddr);
static struct hw_rule *hw_find_reserved(uint64_t vaddr);
static int hw_rule_claimed(int i);
static void hw_rule_clear(int i);
static void hw_rule_publish(int i);
static int hw_restore_insn(void *mm, uint64_t vaddr, uint32_t orig,
                           uint32_t expected);
static void xol_cancel_all(void);
static int xol_drain(void);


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
/* arm() outcome: the address/slot is still held by a pending operation
 * (a worker that could not be joined, or a BRK whose undo failed). Not
 * a plain failure: the rule is reserved, not live. */
#define KF_ARM_BUSY (-5)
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
extern int kp_task_compat_init(long (*probe_read)(void *dst, const void *src,
                                                   unsigned long size));
extern void kp_put_task_struct(void *task);
static void (*p_put_task_struct)(void *task) = 0;
static void (*p_mmput)(void *mm) = 0;
static int (*p_get_cpu)(void) = 0;
static void (*p_put_cpu)(void) = 0;
static int (*p_probe_kernel_write)(void *dst, const void *src, unsigned long size) = 0;
static long (*p_probe_kernel_read)(void *dst, const void *src, unsigned long size) = 0;
static long (*p_probe_user_write)(void *dst, const void *src, unsigned long size) = 0;
static int (*p_register_kprobe)(struct kprobe *p) = 0;
static void (*p_unregister_kprobe)(struct kprobe *p) = 0;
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

#define KF_XOL_CANCEL_NONE 0
#define KF_XOL_CANCEL_REQUESTED 1
#define KF_XOL_CANCEL_COMMITTED 2
#define KF_XOL_STATE_FREE 0
#define KF_XOL_STATE_CLAIMED 1
#define KF_XOL_STATE_LIVE 2
#define KF_XOL_STATE_REAPING 3

struct kf_xol_work {
    void *mm;
    void *task;
    void *map_mm;
    pid_t tgid;
    int slot;           /* IN: rule slot (xslot = page + slot*8) */
    unsigned long base; /* IN: existing XOL page, or 0 to map fresh */
    uint64_t vaddr;     /* IN: target .text address to BRK-patch */
    uint32_t brk;       /* IN: BRK insn to plant */
    uint32_t img0;      /* IN: orig insn copy */
    uint32_t img1;      /* IN: canary word */
    unsigned long addr; /* OUT: mapping or IS_ERR */
    int wres;           /* OUT: write result */
    int done;           /* OUT: release/acquire flag */
    int cancelled;
    int cancel_rollback;
    void *rollback_mm;
    int state;
};

static inline int kf_is_err(const void *ptr);
static void *hw_target_mm(void *task);

#define KF_EXEC_RES_FAIL -1
#define KF_EXEC_RES_OK 0
#define KF_EXEC_RES_CANCELLED -2
#define KF_EXEC_RES_ROLLED_BACK -3
#define KF_EXEC_RES_STUCK -4
#define KF_EXEC_LOST_OWNERSHIP -5

static int kf_xol_fn(void *data)
{
    struct kf_xol_work *w = (struct kf_xol_work *)data;
    void *f = 0;
    void *mm = w->mm;
    unsigned long addr = 0;
    uint32_t img[2];
    uint32_t verify = 0;
    int wr = -1;
    int borrowed = 0;
    int completion = 0;
    while (!__atomic_load_n(&w->task, __ATOMIC_ACQUIRE))
        p_schedule();
    if (__atomic_load_n(&w->cancelled, __ATOMIC_ACQUIRE) ==
            KF_XOL_CANCEL_NONE && p_flush_icache_range &&
            p_filp_open && p_filp_close && p_vm_mmap &&
            p_access_remote_vm && p_use_mm_k && p_unuse_mm_k) {
        p_use_mm_k(mm);
        borrowed = 1;
        if (w->base) {
            addr = w->base;
        } else {
            f = p_filp_open(KF_XOL_LIB, 0, 0);
            if (f && !kf_is_err(f)) {
                addr = p_vm_mmap(f, 0, KF_PAGE_SIZE,
                                 KF_PROT_READ | KF_PROT_EXEC,
                                 KF_MAP_PRIVATE, 0);
                p_filp_close(f, 0);
                f = 0;
            } else {
                pr_info("[kfrida] XOL filp_open failed (%p)\n", f);
            }
        }
        if (addr && !kf_is_err((const void *)addr)) {
            uint64_t xslot = addr + (uint64_t)w->slot * 8ULL;
            int xwr;
            int readback;
            img[0] = w->img0;
            img[1] = w->img1;
            xwr = p_access_remote_vm(mm, (unsigned long)xslot, img, 8,
                                     KF_FOLL_WRITE | KF_FOLL_FORCE);
            if (xwr == 8) {
                readback = p_access_remote_vm(mm, (unsigned long)xslot,
                                              &verify, 4, 0);
                if (readback == 4 && verify == w->img0) {
                    int expected = KF_XOL_CANCEL_NONE;
                    p_flush_icache_range((unsigned long)xslot,
                                         (unsigned long)xslot + 8);
                    completion = __atomic_load_n(&w->cancelled,
                                                 __ATOMIC_ACQUIRE);
                    if (completion == KF_XOL_CANCEL_NONE) {
                        if (!__atomic_compare_exchange_n(
                                &w->cancelled, &expected,
                                KF_XOL_CANCEL_COMMITTED, 0,
                                __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                            completion = expected;
                    }
                    if (completion == KF_XOL_CANCEL_NONE) {
                        int target_read = p_access_remote_vm(
                            mm, (unsigned long)w->vaddr, &verify, 4, 0);
                        if (target_read == 4 && verify == w->img0) {
                            int br = p_access_remote_vm(
                                mm, (unsigned long)w->vaddr, &w->brk, 4,
                                KF_FOLL_WRITE | KF_FOLL_FORCE);
                            if (br == 4) {
                                p_flush_icache_range((unsigned long)w->vaddr,
                                                     (unsigned long)w->vaddr + 4);
                                wr = 8;
                            } else {
                                int restore_read = p_access_remote_vm(
                                    mm, (unsigned long)w->vaddr, &verify, 4, 0);
                                if (restore_read == 4 && verify == w->brk) {
                                    int restore = p_access_remote_vm(
                                        mm, (unsigned long)w->vaddr, &w->img0, 4,
                                        KF_FOLL_WRITE | KF_FOLL_FORCE);
                                    if (restore == 4) {
                                        p_flush_icache_range(
                                            (unsigned long)w->vaddr,
                                            (unsigned long)w->vaddr + 4);
                                    } else {
                                        wr = KF_EXEC_RES_STUCK;
                                    }
                                } else if (restore_read == 4 &&
                                           verify != w->img0) {
                                    wr = KF_EXEC_LOST_OWNERSHIP;
                                }
                                if (wr == -1)
                                    wr = br;
                            }
                        } else {
                            wr = KF_EXEC_LOST_OWNERSHIP;
                        }
                    }
                }
            }
        }
    }
    if (borrowed)
        p_unuse_mm_k(mm);
    if (mm && p_mmput)
        p_mmput(mm);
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
static void *g_xol_mm = 0;
#define KF_XOL_RING_N 4
static struct kf_xol_work xol_ring[KF_XOL_RING_N];
static int g_xol_live_workers = 0;
static int g_shutdown = 0;
static int g_control_lock = 0;

/* IS_ERR equivalent without linux/err.h dependency. */
static inline int kf_is_err(const void *ptr)
{
    return (unsigned long)ptr >= (unsigned long)-4095UL;
}

#define KF_WORK_WAIT_BUDGET 1000000UL
#define KF_EXIT_RETRY_BUDGET 8UL
#define KF_EXEC_PENDING -2

/* Worker outcomes. Only KF_EXEC_RES_OK leaves a BRK behind on a normal
 * (non-cancelled) operation; every other value is a "nothing planted"
 * answer, except RES_STUCK (written, undo failed) which keeps the rule
 * reserved so the hit path steps over the BRK. */
struct kf_exec_work {
    void *mm;
    void *task;
    uint64_t addr;
    uint32_t insn;
    uint32_t expected;
    uint32_t undo;        /* pre-image captured before the write */
    int check_expected;
    int have_undo;
    int result;
    int done;
    int state;
    int cancel;           /* CTL asked to abort/undo this write */
    int slot;             /* rule slot this write belongs to, -1 = none */
    uint64_t vaddr;       /* rule identity this write belongs to */
};

static struct kf_exec_work g_exec_work;

static int kf_exec_fn(void *data)
{
    struct kf_exec_work *w = (struct kf_exec_work *)data;
    uint32_t pre = 0;
    uint32_t word = 0;
    int res = KF_EXEC_RES_FAIL;
    int borrowed = 0;
    int cancel;
    while (!__atomic_load_n(&w->task, __ATOMIC_ACQUIRE)) {
        if (p_schedule)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    if (w->mm && p_access_remote_vm && p_flush_icache_range &&
        p_use_mm_k && p_unuse_mm_k) {
        p_use_mm_k(w->mm);
        borrowed = 1;
        cancel = __atomic_load_n(&w->cancel, __ATOMIC_ACQUIRE);
        if (p_access_remote_vm(w->mm, (unsigned long)w->addr, &pre, 4,
                               0) == 4) {
            w->undo = pre;
            w->have_undo = 1;
            if (w->check_expected && pre == w->insn) {
                res = KF_EXEC_RES_OK;
            } else if (w->check_expected && pre != w->expected) {
                res = KF_EXEC_LOST_OWNERSHIP;
            } else if (cancel) {
                res = KF_EXEC_RES_CANCELLED;
            } else if (p_access_remote_vm(w->mm, (unsigned long)w->addr,
                                          &w->insn, 4,
                                          KF_FOLL_WRITE |
                                              KF_FOLL_FORCE) == 4) {
                p_flush_icache_range((unsigned long)w->addr,
                                     (unsigned long)(w->addr + 4));
                cancel = __atomic_load_n(&w->cancel, __ATOMIC_ACQUIRE);
                if (!cancel) {
                    res = KF_EXEC_RES_OK;
                } else if (p_access_remote_vm(w->mm, (unsigned long)w->addr,
                                              &word, 4, 0) != 4) {
                    res = KF_EXEC_RES_STUCK;
                } else if (word == w->undo) {
                    res = KF_EXEC_RES_ROLLED_BACK;
                } else if (word != w->insn) {
                    res = KF_EXEC_LOST_OWNERSHIP;
                } else if (p_access_remote_vm(w->mm, (unsigned long)w->addr,
                                              &w->undo, 4,
                                              KF_FOLL_WRITE |
                                                  KF_FOLL_FORCE) == 4) {
                    p_flush_icache_range((unsigned long)w->addr,
                                         (unsigned long)(w->addr + 4));
                    res = KF_EXEC_RES_ROLLED_BACK;
                } else {
                    res = KF_EXEC_RES_STUCK;
                }
            }
        }
        if (borrowed)
            p_unuse_mm_k(w->mm);
    }
    __atomic_store_n(&w->result, res, __ATOMIC_RELAXED);
    __atomic_store_n(&w->done, 1, __ATOMIC_RELEASE);
    return 0;
}

/* Single arbiter for "the write is over, what is the rule now?". Runs
 * from CTL (arm / drain) only, after the worker was joined and the work
 * slot freed. A planted BRK is either published behind a live rule or
 * undone: it is never left orphaned. */
static void kf_exec_resolve_rule(int slot, uint64_t vaddr, int result,
                                 int cancel)
{
    struct hw_rule *r;
    if (slot < 0 || slot >= MAX_HW_HOOKS)
        return;
    r = &g_hw_rules[slot];
    if (r->magic != KF_RULE_MAGIC || r->vaddr != vaddr)
        return;                       /* slot recycled: not ours */
    if (__atomic_load_n(&r->active, __ATOMIC_ACQUIRE))
        return;                       /* already published */
    if (!__atomic_load_n(&r->preparing, __ATOMIC_ACQUIRE))
        return;                       /* no arm pending for this op */
    if (!cancel && result == KF_EXEC_RES_OK) {
        /* The write completed and nobody cancelled it: COMMIT the arm.
         * The rule identity was fully written before the patch, so the
         * BRK can be published the moment the worker is reaped. */
        pr_info("[kfrida] exec slot=%d: committing completed write at 0x%llx\n",
                slot, (unsigned long long)vaddr);
        hw_rule_publish(slot);
        return;
    }
    if (result == KF_EXEC_RES_STUCK ||
        result == KF_EXEC_LOST_OWNERSHIP) {
        /* Undo failed: the BRK may be live. Keep valid metadata and the
         * reservation so the hit path steps over it, and so nobody
         * re-arms the same address until detach cleans it up. */
        pr_info("[kfrida] exec slot=%d: write at 0x%llx still live, rule reserved\n",
                slot, (unsigned long long)vaddr);
        return;
    }
    hw_rule_clear(slot);
}

static int kf_exec_reap(void)
{
    struct kf_exec_work *w = &g_exec_work;
    int expected;
    void *task;
    int result, cancel, slot, have_undo, undone = 0;
    uint64_t vaddr, addr;
    uint32_t undo;
    uint32_t expected_value;
    if (__atomic_load_n(&w->state, __ATOMIC_ACQUIRE) != KF_XOL_STATE_LIVE ||
        !__atomic_load_n(&w->done, __ATOMIC_ACQUIRE))
        return 0;
    expected = KF_XOL_STATE_LIVE;
    if (!__atomic_compare_exchange_n(&w->state, &expected,
                                     KF_XOL_STATE_REAPING, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return 0;
    task = __atomic_load_n(&w->task, __ATOMIC_ACQUIRE);
    if (!task || !p_kthread_stop) {
        __atomic_store_n(&w->state, KF_XOL_STATE_LIVE, __ATOMIC_RELEASE);
        return -1;
    }
    result = w->result;
    cancel = __atomic_load_n(&w->cancel, __ATOMIC_ACQUIRE);
    slot = w->slot;
    vaddr = w->vaddr;
    addr = w->addr;
    expected_value = w->insn;
    undo = w->undo;
    have_undo = w->have_undo;
    if (p_kthread_stop(task) != 0) {
        __atomic_store_n(&w->state, KF_XOL_STATE_LIVE, __ATOMIC_RELEASE);
        return -1;
    }
    if (w->mm && p_mmput)
        p_mmput(w->mm);
    w->mm = 0;
    w->task = 0;
    w->addr = 0;
    w->insn = 0;
    w->expected = 0;
    w->check_expected = 0;
    w->undo = 0;
    w->have_undo = 0;
    w->result = -1;
    w->done = 0;
    w->cancel = 0;
    w->slot = -1;
    w->vaddr = 0;
    __atomic_store_n(&w->state, KF_XOL_STATE_FREE, __ATOMIC_RELEASE);
    /* The worker may have written and reported OK a hair before the
     * cancel landed: undo it here (slot already free, so a nested run
     * is safe) instead of leaving a BRK nobody was told about. */
    if (cancel && result == KF_EXEC_RES_OK && have_undo) {
        int restore_rc = hw_restore_insn(g_target_mm, addr, undo,
                                         expected_value);
        if (restore_rc == 0) {
            undone = 1;
        } else {
            result = restore_rc == KF_EXEC_LOST_OWNERSHIP ?
                     KF_EXEC_LOST_OWNERSHIP : KF_EXEC_RES_STUCK;
            pr_info("[kfrida] exec undo failed at 0x%llx rc=%d\n",
                    (unsigned long long)addr, restore_rc);
        }
    }
    if (cancel && result == KF_EXEC_RES_OK && !undone)
        result = KF_EXEC_RES_STUCK;
    kf_exec_resolve_rule(slot, vaddr, result, cancel);
    return 1;
}

static int kf_exec_run(void *mm, uint64_t addr, uint32_t insn,
                       uint32_t expected_value, int check_expected, int slot)
{
    struct kf_exec_work *w = &g_exec_work;
    void *task;
    void *owned_mm;
    void *th;
    int expected = KF_XOL_STATE_FREE;
    int result;
    if (!mm || mm != g_target_mm || !addr || !p_kthread_create_on_node ||
        !p_wake_up_process || !p_kthread_stop || !p_schedule || !p_use_mm_k ||
        !p_unuse_mm_k || !p_access_remote_vm || !p_flush_icache_range ||
        !p_find_get_task_by_vpid || !p_get_task_mm || !p_put_task_struct ||
        !p_mmput)
        return -1;
    if (kf_exec_reap() < 0)
        return -1;
    task = p_find_get_task_by_vpid((int)g_target_tgid);
    if (!task || kf_is_err(task))
        return -1;
    owned_mm = p_get_task_mm(task);
    p_put_task_struct(task);
    if (!owned_mm || kf_is_err(owned_mm))
        return -1;
    if (owned_mm != mm) {
        p_mmput(owned_mm);
        return -1;
    }
    if (!__atomic_compare_exchange_n(&w->state, &expected,
                                     KF_XOL_STATE_CLAIMED, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        p_mmput(owned_mm);
        return -1;
    }
    w->mm = owned_mm;
    w->task = 0;
    w->addr = addr;
    w->insn = insn;
    w->expected = expected_value;
    w->check_expected = check_expected;
    w->undo = 0;
    w->have_undo = 0;
    w->result = -1;
    w->done = 0;
    w->cancel = 0;
    w->slot = slot;
    w->vaddr = (slot >= 0) ? addr : 0;
    __atomic_store_n(&w->state, KF_XOL_STATE_LIVE, __ATOMIC_RELEASE);
    th = p_kthread_create_on_node(kf_exec_fn, w, -1, "kfrida_exec");
    if (!th || kf_is_err(th)) {
        p_mmput(owned_mm);
        w->mm = 0;
        w->expected = 0;
        w->check_expected = 0;
        w->result = -1;
        w->done = 0;
        w->slot = -1;
        w->vaddr = 0;
        __atomic_store_n(&w->state, KF_XOL_STATE_FREE, __ATOMIC_RELEASE);
        return -1;
    }
    __atomic_store_n(&w->task, th, __ATOMIC_RELEASE);
    p_wake_up_process(th);
    for (unsigned long tries = KF_WORK_WAIT_BUDGET; tries; tries--) {
        if (__atomic_load_n(&w->done, __ATOMIC_ACQUIRE))
            break;
        if ((tries & 0xFFUL) == 0 && p_schedule)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    if (!__atomic_load_n(&w->done, __ATOMIC_ACQUIRE)) {
        /* Out of budget: the rule stays reserved (never published) and
         * the worker is told to abort/undo, so a late write cannot turn
         * into an untracked live hook. The reap is the arbiter. */
        __atomic_store_n(&w->cancel, 1, __ATOMIC_RELEASE);
        pr_info("[kfrida] exec worker pending, undo requested\n");
        return KF_EXEC_PENDING;
    }
    result = __atomic_load_n(&w->result, __ATOMIC_RELAXED);
    if (kf_exec_reap() < 0)
        return -1;
    if (result == KF_EXEC_LOST_OWNERSHIP)
        return KF_EXEC_LOST_OWNERSHIP;
    if (result == KF_EXEC_RES_STUCK)
        return KF_EXEC_RES_STUCK;
    return result == KF_EXEC_RES_OK ? 0 : -1;
}

static void kf_exec_cancel(void)
{
    if (__atomic_load_n(&g_exec_work.state, __ATOMIC_ACQUIRE) ==
        KF_XOL_STATE_LIVE)
        __atomic_store_n(&g_exec_work.cancel, 1, __ATOMIC_RELEASE);
}

static int kf_exec_drain(void)
{
    for (unsigned long tries = KF_WORK_WAIT_BUDGET; tries; tries--) {
        int state = __atomic_load_n(&g_exec_work.state, __ATOMIC_ACQUIRE);
        if (state == KF_XOL_STATE_FREE)
            return 0;
        if (state != KF_XOL_STATE_LIVE)
            return -1;
        kf_exec_cancel();
        if (__atomic_load_n(&g_exec_work.done, __ATOMIC_ACQUIRE)) {
            if (kf_exec_reap() < 0)
                return -1;
            if (__atomic_load_n(&g_exec_work.state, __ATOMIC_ACQUIRE) ==
                KF_XOL_STATE_FREE)
                return 0;
            continue;
        }
        if ((tries & 0xFFUL) == 0 && p_schedule)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    return -1;
}

static int hw_exec_write_mm(void *mm, uint64_t addr, uint32_t insn,
                             uint32_t expected, int slot)
{
    return kf_exec_run(mm, addr, insn, expected, 1, slot);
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

static int hw_restore_insn(void *mm, uint64_t vaddr, uint32_t orig,
                           uint32_t expected)
{
    uint32_t verify = 0;
    int rc;
    int wr;
    if (!mm || !vaddr)
        return -1;
    wr = kf_exec_run(mm, vaddr, orig, expected, 1, -1);
    if (wr == KF_EXEC_LOST_OWNERSHIP)
        return wr;
    if (wr != 0)
        return -2;
    rc = hw_remote_read(mm, vaddr, &verify);
    if (rc != 4)
        return -3;
    if (verify != orig)
        return -4;
    return 0;
}

/* NOTE: an earlier revision read task->mm / mm->pgd via extern mirrors
 * of the LKM's offset tables, but the loader leaves those unbound here
 * (read back -1). Instead: mm comes from get_task_mm() (kernel-correct
 * on any layout), used transiently under the caller's task ref. */

/* XOL slot address for a rule slot (8 bytes: orig + canary; the
 * single-step after orig lands at +4, on the canary). */
static inline uint64_t kf_xol_slot(int slot)
{
    return g_xol_base + (uint64_t)slot * 8ULL;
}

static void *hw_target_mm(void *task);
static inline void hw_release_mm(void *mm);
static int xol_restore_target(void *mm, uint64_t vaddr, uint32_t orig,
                             uint32_t expected);

static void xol_release_unstarted(struct kf_xol_work *work)
{
    if (work->mm && p_mmput)
        p_mmput(work->mm);
    work->mm = 0;
    work->task = 0;
    work->map_mm = 0;
    work->tgid = 0;
    work->addr = 0;
    work->wres = -1;
    work->done = 0;
    work->cancelled = KF_XOL_CANCEL_NONE;
    work->cancel_rollback = 0;
    work->rollback_mm = 0;
    __atomic_store_n(&work->state, KF_XOL_STATE_FREE, __ATOMIC_RELEASE);
    __atomic_sub_fetch(&g_xol_live_workers, 1, __ATOMIC_ACQ_REL);
}

#define KF_XOL_TARGET_UNKNOWN -1
#define KF_XOL_TARGET_ALIVE 0
#define KF_XOL_TARGET_ABSENT 1
#define KF_XOL_TARGET_REPLACED 2

static int xol_target_state(void)
{
    void *task;
    void *mm;
    int state;
    if (g_target_tgid <= 0)
        return KF_XOL_TARGET_ABSENT;
    if (!g_target_mm || !p_find_get_task_by_vpid || !p_get_task_mm || !p_mmput)
        return KF_XOL_TARGET_UNKNOWN;
    task = p_find_get_task_by_vpid((int)g_target_tgid);
    if (!task)
        return KF_XOL_TARGET_ABSENT;
    if (kf_is_err(task))
        return KF_XOL_TARGET_UNKNOWN;
    mm = p_get_task_mm(task);
    if (!mm) {
        state = KF_XOL_TARGET_ABSENT;
    } else if (kf_is_err(mm)) {
        state = KF_XOL_TARGET_UNKNOWN;
    } else {
        state = mm == g_target_mm ? KF_XOL_TARGET_ALIVE :
                                      KF_XOL_TARGET_REPLACED;
        p_mmput(mm);
    }
    if (p_put_task_struct)
        p_put_task_struct(task);
    return state;
}

static void xol_retain_fresh_base(struct kf_xol_work *work)
{
    unsigned long addr;
    if (work->base || work->tgid <= 0 || !work->map_mm)
        return;
    addr = __atomic_load_n(&work->addr, __ATOMIC_RELAXED);
    if (!addr || kf_is_err((const void *)addr))
        return;
    if (g_xol_base &&
        (g_xol_tgid != work->tgid || g_xol_mm != work->map_mm))
        return;
    if (!g_xol_base) {
        g_xol_base = (uint64_t)addr;
        g_xol_tgid = work->tgid;
        g_xol_mm = work->map_mm;
    }
}

static int xol_reap(void)
{
    int reaped = 0;
    int failed = 0;
    for (int i = 0; i < KF_XOL_RING_N; i++) {
        struct kf_xol_work *work = &xol_ring[i];
        int expected = KF_XOL_STATE_LIVE;
        if (__atomic_load_n(&work->state, __ATOMIC_ACQUIRE) !=
            KF_XOL_STATE_LIVE ||
            !__atomic_load_n(&work->done, __ATOMIC_ACQUIRE))
            continue;
        if (!__atomic_compare_exchange_n(&work->state, &expected,
                                         KF_XOL_STATE_REAPING, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            continue;
        {
            void *task = __atomic_load_n(&work->task, __ATOMIC_ACQUIRE);
            int rollback = __atomic_load_n(&work->cancel_rollback,
                                           __ATOMIC_ACQUIRE);
            int committed = __atomic_load_n(&work->cancelled,
                                             __ATOMIC_ACQUIRE) ==
                            KF_XOL_CANCEL_COMMITTED;
            if (rollback && committed) {
                int target_state = xol_target_state();
                if (target_state == KF_XOL_TARGET_UNKNOWN) {
                    pr_info("[kfrida] XOL rollback failed slot=%d: target state unavailable\n",
                            work->slot);
                    __atomic_store_n(&work->state, KF_XOL_STATE_LIVE,
                                     __ATOMIC_RELEASE);
                    failed = 1;
                    continue;
                }
                if (target_state == KF_XOL_TARGET_ALIVE) {
                    void *mm = work->rollback_mm;
                    int rc;
                    if (!mm || !g_target_mm || mm != g_target_mm) {
                        pr_info("[kfrida] XOL rollback failed slot=%d: pinned mm unavailable\n",
                                work->slot);
                        __atomic_store_n(&work->state, KF_XOL_STATE_LIVE,
                                         __ATOMIC_RELEASE);
                        failed = 1;
                        continue;
                    }
                    rc = hw_restore_insn(mm, work->vaddr, work->img0,
                                         work->brk);
                    if (rc) {
                        pr_info("[kfrida] XOL rollback failed slot=%d vaddr=0x%llx rc=%d\n",
                                work->slot, (unsigned long long)work->vaddr, rc);
                        __atomic_store_n(&work->state, KF_XOL_STATE_LIVE,
                                         __ATOMIC_RELEASE);
                        failed = 1;
                        continue;
                    }
                }
            }
            if (!task || !p_kthread_stop) {
                pr_info("[kfrida] XOL reap failed slot=%d: worker unavailable\n",
                        work->slot);
                __atomic_store_n(&work->state, KF_XOL_STATE_LIVE,
                                 __ATOMIC_RELEASE);
                failed = 1;
                continue;
            }
            if (p_kthread_stop(task) != 0) {
                __atomic_store_n(&work->state, KF_XOL_STATE_LIVE,
                                 __ATOMIC_RELEASE);
                failed = 1;
                continue;
            }
        }
        xol_retain_fresh_base(work);
        work->task = 0;
        work->mm = 0;
        work->map_mm = 0;
        work->tgid = 0;
        work->slot = 0;
        work->base = 0;
        work->vaddr = 0;
        work->brk = 0;
        work->img0 = 0;
        work->img1 = 0;
        work->addr = 0;
        work->wres = -1;
        work->done = 0;
        work->cancelled = KF_XOL_CANCEL_NONE;
        work->cancel_rollback = 0;
        work->rollback_mm = 0;
        __atomic_store_n(&work->state, KF_XOL_STATE_FREE, __ATOMIC_RELEASE);
        __atomic_sub_fetch(&g_xol_live_workers, 1, __ATOMIC_ACQ_REL);
        reaped = 1;
    }
    return failed ? -1 : reaped;
}

static struct kf_xol_work *xol_claim_work(void)
{
    for (int i = 0; i < KF_XOL_RING_N; i++) {
        int expected = KF_XOL_STATE_FREE;
        if (__atomic_compare_exchange_n(&xol_ring[i].state, &expected,
                                        KF_XOL_STATE_CLAIMED, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return &xol_ring[i];
    }
    return 0;
}

static void xol_cancel_all(void)
{
    for (int i = 0; i < KF_XOL_RING_N; i++) {
        int expected = KF_XOL_CANCEL_NONE;
        if (__atomic_load_n(&xol_ring[i].state, __ATOMIC_ACQUIRE) !=
            KF_XOL_STATE_LIVE)
            continue;
        __atomic_store_n(&xol_ring[i].cancel_rollback, 1, __ATOMIC_RELEASE);
        __atomic_compare_exchange_n(&xol_ring[i].cancelled, &expected,
                                    KF_XOL_CANCEL_REQUESTED, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }
}

static int xol_drain(void)
{
    for (unsigned long tries = KF_WORK_WAIT_BUDGET; tries; tries--) {
        xol_cancel_all();
        xol_reap();
        if (!__atomic_load_n(&g_xol_live_workers, __ATOMIC_ACQUIRE))
            return 0;
        if ((tries & 0xFFUL) == 0 && p_schedule)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    return -1;
}

static int xol_restore_target(void *mm, uint64_t vaddr, uint32_t orig,
                             uint32_t expected)
{
    return hw_restore_insn(mm, vaddr, orig, expected);
}

static int xol_plant(void *task, void *mm, int slot, uint64_t vaddr,
                     uint32_t brk, uint32_t orig)
{
    struct kf_xol_work *work;
    void *th;
    void *wmm = 0;
    unsigned long tries = KF_WORK_WAIT_BUDGET;
    unsigned long addr;
    int wres;
    int fresh;
    int cancel_rollback;
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE))
        return -1;
    if (!task || !mm || !p_vm_mmap || !p_kthread_create_on_node ||
        !p_wake_up_process || !p_kthread_stop || !p_use_mm_k ||
        !p_unuse_mm_k || !p_schedule || !p_filp_open || !p_filp_close ||
        !p_access_remote_vm || !p_get_task_mm || !p_mmput ||
        !p_flush_icache_range)
        return -1;
    if (xol_reap() < 0)
        return -1;
    if (g_xol_base &&
        (g_xol_tgid != g_target_tgid || g_xol_mm != mm))
        return -1;
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE))
        return -1;
    for (int i = 0; i < KF_XOL_RING_N; i++) {
        if (__atomic_load_n(&xol_ring[i].state, __ATOMIC_ACQUIRE) ==
                KF_XOL_STATE_LIVE &&
            __atomic_load_n(&xol_ring[i].cancelled, __ATOMIC_ACQUIRE) ==
                KF_XOL_CANCEL_REQUESTED)
            return -1;
    }
    __atomic_add_fetch(&g_xol_live_workers, 1, __ATOMIC_ACQ_REL);
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE)) {
        __atomic_sub_fetch(&g_xol_live_workers, 1, __ATOMIC_ACQ_REL);
        return -1;
    }
    work = xol_claim_work();
    if (!work) {
        __atomic_sub_fetch(&g_xol_live_workers, 1, __ATOMIC_ACQ_REL);
        return -1;
    }
    wmm = p_get_task_mm(task);
    if (!wmm || kf_is_err(wmm)) {
        if (p_put_task_struct)
            p_put_task_struct(task);
        xol_release_unstarted(work);
        return -1;
    }
    work->mm = wmm;
    work->task = 0;
    work->map_mm = mm;
    work->tgid = g_target_tgid;
    work->slot = slot;
    work->base = g_xol_base;
    work->vaddr = vaddr;
    work->brk = brk;
    work->img0 = orig;
    work->img1 = KF_XOL_CANARY;
    work->addr = 0;
    work->wres = -1;
    work->done = 0;
    work->cancelled = KF_XOL_CANCEL_NONE;
    work->cancel_rollback = 0;
    work->rollback_mm = g_target_mm;
    __atomic_store_n(&work->state, KF_XOL_STATE_LIVE, __ATOMIC_RELEASE);
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE)) {
        xol_release_unstarted(work);
        return -1;
    }
    th = p_kthread_create_on_node(kf_xol_fn, work, -1, "kfrida_xol");
    if (!th || kf_is_err(th)) {
        pr_info("[kfrida] XOL kthread create failed\n");
        xol_release_unstarted(work);
        return -1;
    }
    __atomic_store_n(&work->task, th, __ATOMIC_RELEASE);
    p_wake_up_process(th);
    while (!__atomic_load_n(&work->done, __ATOMIC_ACQUIRE)) {
        if (!tries--)
            break;
        if ((tries & 0xFFUL) == 0)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    if (!__atomic_load_n(&work->done, __ATOMIC_ACQUIRE)) {
        int expected = KF_XOL_CANCEL_NONE;
        __atomic_store_n(&work->cancel_rollback, 1, __ATOMIC_RELEASE);
        if (__atomic_compare_exchange_n(&work->cancelled, &expected,
                                        KF_XOL_CANCEL_REQUESTED, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            pr_info("[kfrida] XOL worker cancelled, ring slot retained\n");
            return -1;
        }
        if (expected != KF_XOL_CANCEL_COMMITTED)
            return -1;
        tries = KF_WORK_WAIT_BUDGET;
        while (!__atomic_load_n(&work->done, __ATOMIC_ACQUIRE)) {
            if (!tries--)
                break;
            if ((tries & 0xFFUL) == 0 && p_schedule)
                p_schedule();
            else
                __asm__ volatile("yield" ::: "memory");
        }
        if (!__atomic_load_n(&work->done, __ATOMIC_ACQUIRE))
            return -1;
    }
    addr = __atomic_load_n(&work->addr, __ATOMIC_RELAXED);
    wres = __atomic_load_n(&work->wres, __ATOMIC_RELAXED);
    fresh = !work->base;
    cancel_rollback = __atomic_load_n(&work->cancel_rollback,
                                      __ATOMIC_ACQUIRE);
    if (xol_reap() < 0)
        return -1;
    if (cancel_rollback)
        return -1;
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE)) {
        if (wres == 8 &&
            xol_restore_target(mm, vaddr, orig, brk) != 0) {
            pr_info("[kfrida] XOL shutdown restore failed vaddr=0x%llx\n",
                    (unsigned long long)vaddr);
            return -1;
        }
        return -1;
    }
    if (!addr || kf_is_err((const void *)addr)) {
        pr_info("[kfrida] XOL vm_mmap failed (%lx)\n", addr);
        return -1;
    }
    if (wres != 8) {
        pr_info("[kfrida] XOL plant writes failed (%d)\n", wres);
        return -1;
    }
    {
        uint32_t verify = 0;
        int readback = hw_remote_read(mm, addr + (uint64_t)slot * 8ULL,
                                      &verify);
        if (readback != 4 || verify != orig) {
            int restore = xol_restore_target(mm, vaddr, orig, brk);
            pr_info("[kfrida] XOL slot %d VERIFY FAIL: wrote 0x%08x read 0x%08x rc=%d restore=%d\n",
                    slot, orig, verify, readback, restore);
            return -1;
        }
        pr_info("[kfrida] XOL slot %d verified 0x%08x\n", slot, verify);
    }
    if (fresh)
        pr_info("[kfrida] XOL page at 0x%llx for tgid %d\n",
                (unsigned long long)addr, (int)g_target_tgid);
    g_xol_base = (uint64_t)addr;
    g_xol_tgid = g_target_tgid;
    g_xol_mm = mm;
    return 0;
}

/* Slot occupancy: live OR reserved. A reserved slot is already spoken
 * for by an arm (or is closing) and must never be handed out twice. */
static int hw_rule_claimed(int i)
{
    return __atomic_load_n(&g_hw_rules[i].active, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&g_hw_rules[i].preparing, __ATOMIC_ACQUIRE);
}

static struct hw_rule *hw_find_rule(uint64_t vaddr)
{
    for (int i = 0; i < MAX_HW_HOOKS; i++) {
        if (!__atomic_load_n(&g_hw_rules[i].active, __ATOMIC_ACQUIRE))
            continue;
        /* Dual-key: match patch site (fault pc) or P-side VA so
         * spoof/skip/unhook/list accept either address. */
        if (g_hw_rules[i].vaddr == vaddr ||
            (g_hw_rules[i].paddr && g_hw_rules[i].paddr == vaddr))
            return &g_hw_rules[i];
    }
    return 0;
}

/* Same dual-key lookup, but reserved arms count: this is what stops a
 * second arm from duplicating an address whose BRK may already exist. */
static struct hw_rule *hw_find_reserved(uint64_t vaddr)
{
    for (int i = 0; i < MAX_HW_HOOKS; i++) {
        if (!hw_rule_claimed(i))
            continue;
        if (g_hw_rules[i].vaddr == vaddr ||
            (g_hw_rules[i].paddr && g_hw_rules[i].paddr == vaddr))
            return &g_hw_rules[i];
    }
    return 0;
}

static int hw_rule_identity(const struct hw_rule *r, uint64_t paddr,
                            uint64_t qaddr)
{
    uint64_t rule_paddr = r->paddr ? r->paddr : r->vaddr;
    return rule_paddr == paddr && r->vaddr == qaddr;
}

static int hw_rule_occupies(const struct hw_rule *r, uint64_t paddr,
                            uint64_t qaddr)
{
    return r->vaddr == paddr || (r->paddr && r->paddr == paddr) ||
           r->vaddr == qaddr || (r->paddr && r->paddr == qaddr);
}

static int hw_arm_conflict(uint64_t paddr, uint64_t qaddr,
                           struct hw_rule **exact)
{
    struct hw_rule *conflict = 0;
    *exact = 0;
    for (int i = 0; i < MAX_HW_HOOKS; i++) {
        struct hw_rule *r = &g_hw_rules[i];
        if (!hw_rule_claimed(i) || !hw_rule_occupies(r, paddr, qaddr))
            continue;
        if (hw_rule_identity(r, paddr, qaddr))
            *exact = r;
        else
            conflict = r;
    }
    return conflict != 0;
}

static int hw_any_rule_claimed(void)
{
    for (int i = 0; i < MAX_HW_HOOKS; i++) {
        if (hw_rule_claimed(i))
            return 1;
    }
    return 0;
}

static void hw_rule_reserve(int i)
{
    __atomic_store_n(&g_hw_rules[i].preparing, 1, __ATOMIC_RELEASE);
}

/* Complete identity + metadata, NOT live. Called before any patch can
 * be visible so a BRK that lands early still has a rule to step over. */
static void hw_rule_init(int i, uint64_t paddr, uint64_t qaddr, int nargs,
                         uint32_t orig, uint32_t cls)
{
    struct hw_rule *r = &g_hw_rules[i];
    r->magic = KF_RULE_MAGIC;
    r->vaddr = qaddr;
    r->paddr = (paddr != qaddr) ? paddr : 0;
    r->nargs = nargs;
    r->skip_origin = 0;
    r->spoof_retval = 0;
    r->hits = 0;
    __atomic_store_n(&r->step_refs, 0, __ATOMIC_RELEASE);
    r->orig_insn = orig;
    r->cls = cls;
    __atomic_store_n(&r->closing, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&r->active, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&r->preparing, 1, __ATOMIC_RELEASE);
    /* A write belongs to the rule that was asked for. hw_arm_conflict returns an
     * existing slot when the same address is armed again, so without this a second
     * hook of one function would inherit the first one's register writes. */
    r->write_mask = 0;
    /* No return address until the function is actually entered. A rule that
     * inherited one from a previous occupant of the slot would let write_ret arm
     * at an address belonging to a different function. */
    r->captured_lr = 0;
    /* The values too, not just the mask. A slot is REUSED, and the CTL0 path sets the
     * value before the mask, so a stale value is harmless until the moment a new
     * write_reg sets that mask bit -- and then it is briefly the previous rule's
     * number. Zeroing here means a reused slot starts with nothing to leak. */
    for (int i = 0; i < 4; i++) r->write_vals[i] = 0;
}

/* Publish: the single transition reserved -> live. */
static void hw_rule_publish(int i)
{
    __atomic_store_n(&g_hw_rules[i].active, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_hw_rules[i].preparing, 0, __ATOMIC_RELEASE);
}

static void hw_rule_clear(int i)
{
    __atomic_store_n(&g_hw_rules[i].closing, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_hw_rules[i].active, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_hw_rules[i].preparing, 0, __ATOMIC_RELEASE);
    g_hw_rules[i].magic = 0;
    g_hw_rules[i].vaddr = 0;
    g_hw_rules[i].paddr = 0;
    g_hw_rules[i].step_refs = 0;
    /* Writes too. The identity fields above are cleared because a stale vaddr is
     * dangerous; these are cleared because a slot is REUSED, and write_vals
     * outliving the rule that set them would write an old value into a new
     * function's registers. */
    g_hw_rules[i].write_mask = 0;
    g_hw_rules[i].captured_lr = 0;
}

static int hw_step_refs_total(void)
{
    int total = 0;
    for (int i = 0; i < MAX_HW_HOOKS; i++)
        total += __atomic_load_n(&g_hw_rules[i].step_refs, __ATOMIC_ACQUIRE);
    return total;
}

static void hw_cleanup_wait(unsigned long tries)
{
    if ((tries & 0xFFUL) == 0 && p_schedule)
        p_schedule();
    else
        __asm__ volatile("yield" ::: "memory");
}

#define KF_DBG_READER_CLOSED (1U << 31)
#define KF_DBG_READER_MASK (KF_DBG_READER_CLOSED - 1U)
static unsigned int g_dbg_reader_state;

static void dbg_gate_close(void)
{
    unsigned int state = __atomic_load_n(&g_dbg_reader_state,
                                          __ATOMIC_ACQUIRE);
    for (;;) {
        if (state & KF_DBG_READER_CLOSED)
            return;
        if (__atomic_compare_exchange_n(&g_dbg_reader_state, &state,
                                         state | KF_DBG_READER_CLOSED, 0,
                                         __ATOMIC_ACQ_REL,
                                         __ATOMIC_RELAXED))
            return;
    }
}

static int dbg_gate_drain(void)
{
    for (unsigned long tries = KF_WORK_WAIT_BUDGET; tries; tries--) {
        if (!(__atomic_load_n(&g_dbg_reader_state, __ATOMIC_ACQUIRE) &
              KF_DBG_READER_MASK))
            return 0;
        hw_cleanup_wait(tries);
    }
    return (__atomic_load_n(&g_dbg_reader_state, __ATOMIC_ACQUIRE) &
            KF_DBG_READER_MASK) ? -1 : 0;
}

static void dbg_gate_reopen(void)
{
    unsigned int state;
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE))
        return;
    state = __atomic_load_n(&g_dbg_reader_state, __ATOMIC_ACQUIRE);
    for (;;) {
        if (!(state & KF_DBG_READER_CLOSED))
            return;
        if (__atomic_compare_exchange_n(&g_dbg_reader_state, &state,
                                         state & ~KF_DBG_READER_CLOSED, 0,
                                         __ATOMIC_ACQ_REL,
                                         __ATOMIC_RELAXED)) {
            if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE))
                dbg_gate_close();
            return;
        }
        if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE))
            return;
    }
}

static void hw_rules_reopen(void)
{
    for (int i = 0; i < MAX_HW_HOOKS; i++) {
        if (hw_rule_claimed(i))
            __atomic_store_n(&g_hw_rules[i].closing, 0, __ATOMIC_RELEASE);
    }
}

static void hw_cleanup_abort(void)
{
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE))
        return;
    hw_rules_reopen();
    dbg_gate_reopen();
}

static int hw_step_drain_rule(struct hw_rule *rule)
{
    for (unsigned long tries = KF_WORK_WAIT_BUDGET; tries; tries--) {
        if (!__atomic_load_n(&rule->step_refs, __ATOMIC_ACQUIRE))
            return 0;
        hw_cleanup_wait(tries);
    }
    return __atomic_load_n(&rule->step_refs, __ATOMIC_ACQUIRE) ? -1 : 0;
}

static int hw_step_drain_all(void)
{
    for (unsigned long tries = KF_WORK_WAIT_BUDGET; tries; tries--) {
        if (!hw_step_refs_total())
            return 0;
        hw_cleanup_wait(tries);
    }
    return hw_step_refs_total() ? -1 : 0;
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
        return 0;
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

/* Straight-XOL arm failed after the plant attempt. Guarantee that no
 * live BRK survives a rule nobody can reach: cancel/join the XOL worker,
 * restore the patch site if the BRK did land, then either free the slot
 * (clean) or keep it reserved with valid metadata — a stuck BRK is then
 * stepped over by the hit path instead of spinning.
 * Returns -2 when the site is clean, KF_ARM_BUSY when it is not. */
static int hw_arm_abort(void *mm, int slot, uint64_t qaddr, uint32_t brk,
                        uint32_t orig)
{
    int drain_rc;
    int clean;
    __atomic_store_n(&g_hw_rules[slot].closing, 1, __ATOMIC_RELEASE);
    dbg_gate_close();
    if (dbg_gate_drain() != 0) {
        pr_info("[kfrida] abort slot=%d: debug readers remain, rule reserved\n",
                slot);
        hw_cleanup_abort();
        return KF_ARM_BUSY;
    }
    xol_cancel_all();
    drain_rc = xol_drain();
    clean = drain_rc == 0 && mm && qaddr;
    if (mm && qaddr) {
        int restore_rc = hw_restore_insn(mm, qaddr, orig, brk);
        if (restore_rc != 0) {
            clean = 0;
            pr_info("[kfrida] abort slot=%d: restore at 0x%llx failed rc=%d, rule reserved\n",
                    slot, (unsigned long long)qaddr, restore_rc);
        }
    }
    if (drain_rc != 0)
        pr_info("[kfrida] abort slot=%d: XOL worker unjoined, rule reserved\n",
                slot);
    if (clean) {
        hw_rule_clear(slot);
        if (hw_any_rule_claimed())
            dbg_gate_reopen();
        else
            dbg_hook_remove();
        return -2;
    }
    hw_cleanup_abort();
    return KF_ARM_BUSY;
}

/* Arm a slot; existing vaddr entry is updated in place.
 * hw_arm_at separates the READ site (pristine P VA, where orig is
 * sampled) from the PATCH site (where the BRK lands). Classic hooks
 * pass the same address for both; shade (Q-alias) hooks read P and
 * patch Q so the scanner never sees the BRK.
 * The slot is reserved and its identity written BEFORE any patch can
 * exist, and published only once the patch is verified.
 * Returns slot >= 0, -1 when the registry is full, -2 when the
 * remote patch failed (API missing / bad address / target gone),
 * -3 when the first instruction is not XOL-safe (hook refused),
 * -5 when the address is still held by a pending arm (KF_ARM_BUSY). */
static int hw_arm_at(uint64_t paddr, uint64_t qaddr, int nargs)
{
    struct hw_rule *exact = 0;
    void *task, *mm;
    uint32_t orig = 0, brk = 0;
    uint64_t xslot;
    int slot = -1;
    if (!qaddr)
        return -2;
    if (hw_arm_conflict(paddr, qaddr, &exact))
        return KF_ARM_BUSY;
    if (exact) {
        if (!__atomic_load_n(&exact->active, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&exact->closing, __ATOMIC_ACQUIRE))
            return KF_ARM_BUSY;
        exact->nargs = nargs;
        return (int)(exact - g_hw_rules);
    }
    if (g_target_tgid <= 0 || !p_find_get_task_by_vpid || !p_access_remote_vm)
        return -2;
    if (!p_flush_icache_range || !p_use_mm_k || !p_unuse_mm_k ||
        !p_kthread_create_on_node || !p_wake_up_process || !p_kthread_stop ||
        !p_schedule || !p_get_task_mm || !p_mmput || !p_put_task_struct ||
        !p_user_enable_single_step || !p_user_disable_single_step)
        return -4;
    for (int i = 0; i < MAX_HW_HOOKS; i++) {
        if (!hw_rule_claimed(i)) { slot = i; break; }
    }
    if (slot == -1)
        return -1;
    /* Reserve BEFORE anything can be planted: from here on no second
     * arm can take this slot or this address. Every exit below either
     * publishes it or releases it. */
    hw_rule_reserve(slot);
    task = p_find_get_task_by_vpid((int)g_target_tgid);
    if (!task || kf_is_err(task)) {
        hw_rule_clear(slot);
        return -2;
    }
    mm = hw_target_mm(task);
    if (!mm) {
        if (p_put_task_struct)
            p_put_task_struct(task);
        hw_rule_clear(slot);
        return -2;
    }
    if (mm != g_target_mm) {
        hw_release_mm(mm);
        p_put_task_struct(task);
        hw_rule_clear(slot);
        return -2;
    }
    if (hw_remote_read(mm, paddr, &orig) <= 0) {
        pr_info("[kfrida] remote read of 0x%llx failed\n",
                (unsigned long long)paddr);
        hw_release_mm(mm);
        if (p_put_task_struct)
            p_put_task_struct(task);
        hw_rule_clear(slot);
        return -2;
    }
    enum kf_cls cls = kf_classify(orig);
    if (!kf_is_hookable(cls)) {
        pr_info("[kfrida] REFUSE hook at 0x%llx: first insn 0x%08x class=%d\n",
                (unsigned long long)paddr, orig, (int)cls);
        hw_release_mm(mm);
        if (p_put_task_struct)
            p_put_task_struct(task);
        hw_rule_clear(slot);
        return -3;
    }

    if (dbg_hook_ensure() != 0) {
        hw_release_mm(mm);
        if (p_put_task_struct)
            p_put_task_struct(task);
        hw_rule_clear(slot);
        return -4;
    }

    brk = kf_brk_insn(slot);
    /* Identity + metadata are complete but NOT live: a BRK that lands
     * inside the plant window is stepped over by the hit path. */
    hw_rule_init(slot, paddr, qaddr, nargs, orig, (uint32_t)cls);

    if (cls == KF_CLS_STRAIGHT) {
        /* All planting (XOL slot fill + BRK + I-cache maintenance) happens
         * inside the worker with the target mm borrowed. BRK lands at
         * the PATCH site (Q for shade hooks). */
        if (xol_plant(task, mm, slot, qaddr, brk, orig)) {
            int rc = hw_arm_abort(mm, slot, qaddr, brk, orig);
            hw_release_mm(mm);
            if (p_put_task_struct)
                p_put_task_struct(task);
            return rc;
        }
        xslot = kf_xol_slot(slot);
    } else {
        int exec_rc;
        /* Simulated instruction: no XOL slot needed, zero stepping needed.
         * The exec worker owns the write; the rule stays reserved until
         * the reap publishes it (commit) or undoes it (rollback). */
        exec_rc = hw_exec_write_mm(mm, qaddr, brk, orig, slot);
        if (exec_rc == KF_EXEC_PENDING) {
            pr_info("[kfrida] arm slot=%d: exec worker unjoined at 0x%llx, rule reserved\n",
                    slot, (unsigned long long)qaddr);
            hw_release_mm(mm);
            if (p_put_task_struct)
                p_put_task_struct(task);
            return KF_ARM_BUSY;
        }
        if (exec_rc != 0) {
            pr_info("[kfrida] remote patch of 0x%llx failed rc=%d\n",
                    (unsigned long long)qaddr, exec_rc);
            if (exec_rc == KF_EXEC_RES_STUCK ||
                exec_rc == KF_EXEC_LOST_OWNERSHIP) {
                hw_release_mm(mm);
                if (p_put_task_struct)
                    p_put_task_struct(task);
                return KF_ARM_BUSY;
            }
            /* The reap already resolved the rule when it could. Only
             * release it here if no worker can still write; otherwise the
             * slot stays reserved and the pending reap decides. */
            if (__atomic_load_n(&g_exec_work.state, __ATOMIC_ACQUIRE) !=
                KF_XOL_STATE_FREE) {
                hw_release_mm(mm);
                if (p_put_task_struct)
                    p_put_task_struct(task);
                return KF_ARM_BUSY;
            }
            if (__atomic_load_n(&g_hw_rules[slot].preparing, __ATOMIC_ACQUIRE))
                hw_rule_clear(slot);
            hw_release_mm(mm);
            if (p_put_task_struct)
                p_put_task_struct(task);
            return -2;
        }
        xslot = 0;
    }

    hw_release_mm(mm);
    if (p_put_task_struct)
        p_put_task_struct(task);

    hw_rule_publish(slot);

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
    struct hw_rule *r = hw_find_reserved(vaddr);
    void *task = 0;
    void *mm = 0;
    uint64_t patch;
    uint32_t orig;
    int index;
    int mm_ok = 0;
    int terminal = 0;
    int rc = -1;
    if (!r)
        return -1;
    index = (int)(r - g_hw_rules);
    patch = r->vaddr;
    orig = r->orig_insn;
    __atomic_store_n(&r->closing, 1, __ATOMIC_RELEASE);
    dbg_gate_close();
    if (dbg_gate_drain() != 0) {
        pr_info("[kfrida] unarm failed: debug readers remain, rule retained\n");
        goto fail;
    }
    if (!__atomic_load_n(&r->active, __ATOMIC_ACQUIRE)) {
        kf_exec_cancel();
        if (kf_exec_drain() != 0) {
            pr_info("[kfrida] unarm failed: exec worker remains, rule retained\n");
            goto fail;
        }
        xol_cancel_all();
        if (xol_drain() != 0) {
            pr_info("[kfrida] unarm failed: pending XOL worker, rule retained\n");
            goto fail;
        }
        if (!hw_rule_claimed(index) || r->magic != KF_RULE_MAGIC) {
            if (hw_any_rule_claimed())
                dbg_gate_reopen();
            else
                dbg_hook_remove();
            rc = 0;
            goto out;
        }
    }
    if (hw_step_drain_rule(r) != 0) {
        pr_info("[kfrida] unarm failed: step refs remain, rule retained\n");
        goto fail;
    }
    if (g_target_tgid <= 0) {
        terminal = 1;
        pr_info("[kfrida] unarm: target absent, dropping metadata\n");
    } else if (!g_target_mm || !p_find_get_task_by_vpid ||
               !p_get_task_mm || !p_mmput) {
        pr_info("[kfrida] unarm failed: target mm pin unavailable\n");
        goto fail;
    } else {
        task = p_find_get_task_by_vpid((int)g_target_tgid);
        if (!task) {
            terminal = 1;
            pr_info("[kfrida] unarm: target absent, dropping metadata\n");
        } else if (kf_is_err(task)) {
            task = 0;
            pr_info("[kfrida] unarm failed: target task lookup failed\n");
            goto fail;
        } else {
            mm = p_get_task_mm(task);
            if (!mm) {
                terminal = 1;
                pr_info("[kfrida] unarm: target mm absent, dropping metadata\n");
            } else if (kf_is_err(mm)) {
                mm = 0;
                pr_info("[kfrida] unarm failed: target mm lookup failed\n");
                goto fail;
            } else if (mm != g_target_mm) {
                terminal = 1;
                pr_info("[kfrida] unarm: tgid %d mm replaced, dropping metadata\n",
                        (int)g_target_tgid);
            } else {
                mm_ok = 1;
            }
        }
    }
    if (mm_ok) {
        rc = hw_restore_insn(mm, patch, orig, kf_brk_insn(index));
        if (rc) {
            pr_info("[kfrida] unarm failed at 0x%llx rc=%d, rule retained\n",
                    (unsigned long long)patch, rc);
            rc = -1;
            goto fail;
        }
    } else if (!terminal) {
        goto fail;
    }
    hw_rule_clear(index);
    if (hw_any_rule_claimed())
        dbg_gate_reopen();
    else
        dbg_hook_remove();
    rc = 0;
    goto out;
fail:
    hw_cleanup_abort();
out:
    hw_release_mm(mm);
    if (task && p_put_task_struct)
        p_put_task_struct(task);
    return rc;
}

static int hw_clear_all_rules(void)
{
    void *task = 0, *mm = 0;
    int active = 0;
    int failures = 0;
    int mm_ok = 0;
    int terminal = 0;
    for (int i = 0; i < MAX_HW_HOOKS; i++) {
        if (hw_rule_claimed(i)) {
            active++;
            __atomic_store_n(&g_hw_rules[i].closing, 1, __ATOMIC_RELEASE);
        }
    }
    dbg_gate_close();
    if (dbg_gate_drain() != 0) {
        pr_info("[kfrida] clear failed: debug readers remain, rules retained\n");
        failures = active ? active : 1;
        goto fail;
    }
    kf_exec_cancel();
    if (kf_exec_drain() != 0) {
        pr_info("[kfrida] clear failed: exec worker remains, rules retained\n");
        failures = active ? active : 1;
        goto fail;
    }
    xol_cancel_all();
    if (xol_drain() != 0) {
        pr_info("[kfrida] clear failed: XOL worker remains, rules retained\n");
        failures = active ? active : 1;
        goto fail;
    }
    active = 0;
    for (int i = 0; i < MAX_HW_HOOKS; i++) {
        if (hw_rule_claimed(i))
            active++;
    }
    if (hw_step_drain_all() != 0) {
        pr_info("[kfrida] clear failed: step refs remain, rules retained\n");
        failures = active ? active : 1;
        goto fail;
    }
    if (active) {
        if (g_target_tgid <= 0) {
            terminal = 1;
            pr_info("[kfrida] clear: target absent, dropping metadata\n");
        } else if (!g_target_mm || !p_find_get_task_by_vpid ||
                   !p_get_task_mm || !p_mmput) {
            pr_info("[kfrida] clear failed: target mm pin unavailable\n");
            failures = active;
            goto fail;
        } else {
            task = p_find_get_task_by_vpid((int)g_target_tgid);
            if (!task) {
                terminal = 1;
                pr_info("[kfrida] clear: target absent, dropping metadata\n");
            } else if (kf_is_err(task)) {
                task = 0;
                pr_info("[kfrida] clear failed: target task lookup failed\n");
                failures = active;
                goto fail;
            } else {
                mm = p_get_task_mm(task);
                if (!mm) {
                    terminal = 1;
                    pr_info("[kfrida] clear: target mm absent, dropping metadata\n");
                } else if (kf_is_err(mm)) {
                    mm = 0;
                    pr_info("[kfrida] clear failed: target mm lookup failed\n");
                    failures = active;
                    goto fail;
                } else if (mm != g_target_mm) {
                    terminal = 1;
                    pr_info("[kfrida] clear: tgid %d mm replaced, dropping metadata\n",
                            (int)g_target_tgid);
                } else {
                    mm_ok = 1;
                }
            }
        }
    }
    for (int i = 0; i < MAX_HW_HOOKS; i++) {
        if (hw_rule_claimed(i)) {
            int rc;
            if (!mm_ok) {
                if (!terminal) {
                    failures++;
                    continue;
                }
            } else {
                rc = hw_restore_insn(mm, g_hw_rules[i].vaddr,
                                     g_hw_rules[i].orig_insn,
                                     kf_brk_insn(i));
                if (rc) {
                    pr_info("[kfrida] clear failed slot=%d vaddr=0x%llx rc=%d, rule retained\n",
                            i, (unsigned long long)g_hw_rules[i].vaddr, rc);
                    failures++;
                    continue;
                }
            }
        }
        hw_rule_clear(i);
    }
    if (!failures) {
        g_xol_base = 0;
        g_xol_tgid = 0;
        g_xol_mm = 0;
        dbg_hook_remove();
        goto out;
    }
fail:
    hw_cleanup_abort();
out:
    hw_release_mm(mm);
    if (task && p_put_task_struct)
        p_put_task_struct(task);
    return failures;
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
/* Verified against the running kernel: offsets measured on-device with an
 * NDK-built probe are
 *   type@0 size@4 wakeup_events@48 bp_type@52 bp_addr@56 bp_len@64
 *   sizeof(struct perf_event_attr)=136
 * Note the 4-byte gap between the `flags` bitfield (ends at 40) and
 * wakeup_events (48) - a hand-rolled struct that omits it shifts every
 * subsequent field by 4 bytes, which is why the kernel saw type=0. */
struct kf_perf_attr {
    uint32_t type;
    uint32_t size;
    uint64_t config;
    uint64_t sample_period;
    uint64_t sample_type;
    uint64_t read_format;
    uint64_t flags;              /* bitfield occupies bytes 40..47 */
    uint32_t wakeup_events;      /* @48 */
    uint32_t bp_type;            /* @52 */
    uint64_t bp_addr;            /* @56 */
    uint64_t bp_len;             /* @64 */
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
    uint64_t sig_data;
    /* pad out to the kernel's 136 so size= is honest */
    uint64_t reserved_pad[3];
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
static void (*p_perf_event_enable)(void *event) = 0;
static void (*p_perf_event_disable)(void *event) = 0;
static int (*p_hw_breakpoint_slots)(int type) = 0;
/* v2.8.0: per-CPU MDSCR_EL1 programming. MDE (bit15) + KDE (bit13)
 * must be set or the CPU never raises monitor debug exceptions:
 * breakpoints "register" but stay silent (proven by bpinfo
 * mdscr=0x1000 on this Samsung 4.19). HDE (bit14) stays 0.
 *
 * ---------------------------------------------------------------------------
 * FORBIDDEN ON THIS DEVICE.  DO NOT ENABLE THIS PATH.
 *
 * `msr mdscr_el1, 1` PANICKED THE PHONE on 2026-10-03.  The write below is a
 * different value (cur | MDE|KDE) rather than 1, and on every online CPU at
 * every arm -- so whether THAT value is safe on this Samsung 4.19 is UNKNOWN
 * and untestable without risking the device.
 *
 * The prohibition used to live only in four sibling files' comments
 * (onleave2.c, pt_hwbreak.c, ptrace_onleave.c, hooker/ptraceleave.py) and in a
 * memory note that pinned it to LINE NUMBERS, which move.  A prohibition that
 * does not travel with the code is not a prohibition.
 *
 * The shot pipeline does not use this module at all -- it is /proc/<pid>/mem
 * plus ptrace -- so the default path stays OFF and the BRK engine simply
 * registers silently, which is what it did before v2.8.0.
 *
 * If you need this on a device where it is known to be safe, build with
 * -DKF_ALLOW_MDSCR_PROGRAMMING=1 and say in the commit why.
 * --------------------------------------------------------------------------- */
#ifndef KF_ALLOW_MDSCR_PROGRAMMING
#define KF_ALLOW_MDSCR_PROGRAMMING 0      /* OFF. The default is the safe one. */
#endif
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
#if KF_ALLOW_MDSCR_PROGRAMMING
static void kf_mdscr_enable_all(void);
static void kf_mdscr_restore_all(void);
#endif

/* ---- DIAG: read the real debug registers ----
 * Settles the question the whole hw-bp investigation turns on: is the
 * breakpoint actually programmed into a CPU debug register, or does the
 * perf path allocate a slot and never write BVR/BCR?
 * DBGBVR<n>_EL1 holds the compare address, DBGBCR<n>_EL1 the control word
 * (bit0 = E, bit4 = PNC, bits[5:1] BAS, bit11 = HMC, bits[16:14] privilege).
 */
#define KF_DBGBCR0 0x1e20
#define KF_DBGBVR0 0x1e30
#define KF_MAX_BP_REGS 8

#if KF_ALLOW_MDSCR_PROGRAMMING
static void kf_dump_debug_regs(void)
{
    unsigned long long mdscr = 0, bcr = 0, bvr = 0;
    int n_enabled = 0;

    asm volatile("mrs %0, mdscr_el1" : "=r"(mdscr));
    pr_info("[kfrida] MDSCR_EL1=0x%llx (MDE=%d KDE=%d)\n",
            mdscr, (int)((mdscr >> 15) & 1), (int)((mdscr >> 13) & 1));

    for (int n = 0; n < KF_MAX_BP_REGS; n++) {
        switch (n) {
        case 0: asm volatile("mrs %0, dbgbcr0_el1" : "=r"(bcr));
                asm volatile("mrs %0, dbgbvr0_el1" : "=r"(bvr)); break;
        case 1: asm volatile("mrs %0, dbgbcr1_el1" : "=r"(bcr));
                asm volatile("mrs %0, dbgbvr1_el1" : "=r"(bvr)); break;
        case 2: asm volatile("mrs %0, dbgbcr2_el1" : "=r"(bcr));
                asm volatile("mrs %0, dbgbvr2_el1" : "=r"(bvr)); break;
        case 3: asm volatile("mrs %0, dbgbcr3_el1" : "=r"(bcr));
                asm volatile("mrs %0, dbgbvr3_el1" : "=r"(bvr)); break;
        case 4: asm volatile("mrs %0, dbgbcr4_el1" : "=r"(bcr));
                asm volatile("mrs %0, dbgbvr4_el1" : "=r"(bvr)); break;
        case 5: asm volatile("mrs %0, dbgbcr5_el1" : "=r"(bcr));
                asm volatile("mrs %0, dbgbvr5_el1" : "=r"(bvr)); break;
        case 6: asm volatile("mrs %0, dbgbcr6_el1" : "=r"(bcr));
                asm volatile("mrs %0, dbgbvr6_el1" : "=r"(bvr)); break;
        default: asm volatile("mrs %0, dbgbcr7_el1" : "=r"(bcr));
                asm volatile("mrs %0, dbgbvr7_el1" : "=r"(bvr)); break;
        }
        if (bcr & 1)
            n_enabled++;
        pr_info("[kfrade]   BP%d BCR=0x%llx BVR=0x%llx%s\n", n, bcr, bvr,
                (bcr & 1) ? "  <== ENABLED" : "");
    }
    pr_info("[kfrida] %d/%d breakpoint slots enabled on this CPU\n",
            n_enabled, KF_MAX_BP_REGS);
    pr_info("[kfrida] armed target vaddr = 0x%llx\n",
            (unsigned long long)(g_perf_bp[0].vaddr));
}
#endif /* KF_ALLOW_MDSCR_PROGRAMMING -- see the prohibition above. */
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
    /* Prove delivery independently of the slot match: any breakpoint
     * exception reaching here means the debug register fired. */
    {
        static int any_bp = 0;
        if (any_bp < 8) {
            any_bp++;
            pr_info("[kfrida] PERF-BP EXCEPTION pc=0x%llx x0=0x%llx x1=0x%llx\n",
                    (unsigned long long)pc, (unsigned long long)r->regs[0],
                    (unsigned long long)r->regs[1]);
        }
    }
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

/* Install a hardware breakpoint from inside the target's own context.
 *
 * arch/arm64/kernel/hw_breakpoint.c:arch_install_hw_breakpoint() takes
 * debug_info from `current` and programs BCR/BVR for it. Called from our
 * supercall, `current` is kfcli, so the registers are programmed for the
 * wrong task and the game's execution never matches. Borrowing the target's
 * mm from a kthread makes current->thread.debug the game's, which is what
 * the arch code expects.
 */
struct kf_bp_work {
    struct kf_perf_attr attr;
    uint64_t vaddr;
    void *evt;
    int done;
    void *mm;
};

static int kf_bp_worker(void *data)
{
    struct kf_bp_work *w = (struct kf_bp_work *)data;
    if (w->mm && p_use_mm_k)
        p_use_mm_k(w->mm);
    w->evt = p_register_user_hw_bp(&w->attr, (void *)kf_bp_overflow,
                                   0, g_target_task);
    w->done = 1;
    if (w->mm && p_unuse_mm_k)
        p_unuse_mm_k(w->mm);
    return 0;
}

static void *kf_bp_install_in_target(struct kf_perf_attr attr,
                                     uint64_t vaddr, int which)
{
    struct kf_bp_work w;
    struct task_struct *th = 0;
    void *mm = 0;
    int waited = 0;

    if (!p_register_user_hw_bp || !p_kthread_create_on_node ||
        !p_wake_up_process || !p_kthread_stop || !p_use_mm_k ||
        !p_unuse_mm_k || !p_schedule || !g_target_task) {
        return (void *)-22;
    }
    k_memset(&w, 0, sizeof(w));
    w.attr = attr;
    w.attr.size = attr.size;
    w.vaddr = vaddr;
    w.mm = g_target_mm;

    /* (fn, data, node, namefmt, ...) — namefmt must be the 4th arg.
     * Passing an extra 0 before it made vsnprintf() run on NULL and panic
     * the CPU (trace: vsnprintf <- __kthread_create_on_node). */
    th = p_kthread_create_on_node(kf_bp_worker, &w, 0, "kf_bp");
    if (!th || kf_is_err(th)) {
        pr_info("[kfrida] kf_bp kthread create failed\n");
        return (void *)-22;
    }
    p_wake_up_process(th);
    while (!w.done && waited < 2000) {
        p_schedule();
        waited++;
    }
    if (!w.done) {
        pr_info("[kfrida] kf_bp worker timed out\n");
        p_kthread_stop(th);
        return (void *)-110;
    }
    p_kthread_stop(th);
    if (kf_is_err(w.evt)) {
        pr_info("[kfrida] kf_bp register in target ctx failed: %ld\n",
                (long)w.evt);
        return w.evt;
    }
    pr_info("[kfrida] kf_bp installed 0x%llx from target context\n",
            (unsigned long long)vaddr);
    (void)mm;
    return w.evt;
}

/* Arm a true HW breakpoint. Returns slot >= 0, -1 slots full,
 * -2 registration failed (dmesg has the errno). */
static int perf_arm(uint64_t vaddr, int nargs)
{
    static const uint32_t try_sizes[] = { 128, 112, 104, 96 };
    void *task;
    void *mm;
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
    if (g_target_tgid <= 0 || !g_target_mm || !p_find_get_task_by_vpid ||
        !p_get_task_mm || !p_mmput || !p_put_task_struct ||
        !p_register_user_hw_bp || !p_unregister_hw_bp)
        return -2;
    /* v2.8.0: without MDE+KDE the CPU never raises the exception and
     * registration stays silent (bpinfo mdscr=0x1000). Enable first.
     *
     * FORBIDDEN ON THIS DEVICE -- see the KF_MDSCR_WANT comment above. Writing
     * MDSCR_EL1 panicked the phone on 2026-10-03, and the value this writes is a
     * different one that has never been tried. The write is compiled OUT unless
     * someone builds with -DKF_ALLOW_MDSCR_PROGRAMMING=1 and says why.
     *
     * Without it the breakpoint registers but stays silent, which is the
     * pre-v2.8.0 behaviour and is safe. */
#if KF_ALLOW_MDSCR_PROGRAMMING
    kf_mdscr_enable_all();
#endif
    task = p_find_get_task_by_vpid((int)g_target_tgid);
    if (!task || kf_is_err(task))
        return -2;
    mm = p_get_task_mm(task);
    if (!mm || kf_is_err(mm)) {
        p_put_task_struct(task);
        return -2;
    }
    if (mm != g_target_mm) {
        p_mmput(mm);
        p_put_task_struct(task);
        return -2;
    }
    p_mmput(mm);
    if (p_put_task_struct)
        p_put_task_struct(task);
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
        /*
         * arm64: arch_install_hw_breakpoint() reads `current->thread.debug`
         * and writes the debug registers for `current`. Registering from
         * our supercall context installs it for KFCLI, not the game. The
         * event must therefore be created from a kthread that has borrowed
         * the target's mm, so `current` carries the game's debug_info.
         */
        evt = kf_bp_install_in_target(attr, vaddr, i);
        if (!kf_is_err(evt) && evt) {
            /* perf_event_enable() returns void on this kernel — do not
             * read a value from it. */
            if (p_perf_event_enable)
                p_perf_event_enable(evt);
            g_perf_bp[slot].active = 1;
            g_perf_bp[slot].vaddr = vaddr;
            g_perf_bp[slot].nargs = nargs;
            g_perf_bp[slot].hits = 0;
            g_perf_bp[slot].evt = evt;
            g_perf_bp[slot].tsk = task;
            pr_info("[kfrida] PERF-BP slot=%d vaddr=0x%llx installed in target ctx (attrsize=%u)\n",
                    slot, (unsigned long long)vaddr, try_sizes[i]);
            return slot;
        }
        if (kf_is_err(evt)) {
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

/* IPI body: runs on each CPU (atomic, no sleep, no kallsyms).
 * FORBIDDEN on this device -- see the KF_MDSCR_WANT comment. Compiled out
 * unless someone opts in explicitly. */
#if KF_ALLOW_MDSCR_PROGRAMMING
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
#endif /* KF_ALLOW_MDSCR_PROGRAMMING */

/* v2.8.0 DIAG: snapshot physical DBGBVR/BCR on every CPU. Read-only
 * (BCR untouched) — proves whether the perf core actually installed
 * our breakpoint anywhere.
 *
 * FORBIDDEN ON THIS DEVICE.  Reading DBGBCR<n>_EL1 and DBGBVR<n>_EL1 is part of the
 * same prohibition as writing MDSCR_EL1, which panicked the phone on 2026-10-03. This
 * is the SECOND independent reader of those registers (the first is
 * kf_dump_debug_regs), and guarding only one of them left fourteen forbidden reads in
 * the default build -- which is why audit/verify_msr.py checks the MACHINE CODE rather
 * than the source. Compiled out with everything else.
 */
#if KF_ALLOW_MDSCR_PROGRAMMING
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
#endif /* KF_ALLOW_MDSCR_PROGRAMMING */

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
static int g_dbg_kprobe = 0; /* 1 if kprobe fallback is active */

/* Forward declaration — defined later in the file */
static void before_do_debug_inner(hook_fargs6_t *args, void *udata);

/* Kprobe fallback: when hook_wrap(do_debug_exception) fails (C function
 * prologue with unrelocatable instructions), use a kprobe instead.
 * The kprobe pre_handler receives struct pt_regs * from which we extract
 * the 3 args that do_debug_exception would have received:
 *   x0 = addr_if_watchpoint, x1 = esr, x2 = regs (the pt_regs ptr itself) */
static struct kprobe g_dbg_kp = { .symbol_name = "do_debug_exception" };

static int kf_dbg_kprobe_pre(struct kprobe *p, struct pt_regs *regs)
{
    hook_fargs6_t fake_args;
    (void)p;
    if (!regs || !g_dbg_hooked)
        return 0;
    /* Construct fake hook_fargs6_t from pt_regs */
    fake_args.args[0] = regs->regs[0]; /* addr_if_watchpoint */
    fake_args.args[1] = regs->regs[1]; /* esr */
    fake_args.args[2] = (uint64_t)regs; /* pt_regs * */
    before_do_debug_inner(&fake_args, 0);
    return 0;
}

/* Per-hit printk cap: a hot hook fires 100k+/sec; an uncapped pr_info
 * from debug context storms the console lock and hangs/panics the
 * phone (observed). All per-hit logs go through this (first 32 per
 * boot); counters (hits) and the event ring stay exact. */
static int kf_log_n = 0;
#define KF_LOG_CAP 32

static void before_do_debug(hook_fargs6_t *args, void *udata);
static void after_do_debug(hook_fargs6_t *args, void *udata);
static void before_do_debug_inner(hook_fargs6_t *args, void *udata);

static void hw_step_ref_done(struct hw_rule *rule)
{
    int refs = __atomic_load_n(&rule->step_refs, __ATOMIC_ACQUIRE);
    while (refs > 0) {
        if (__atomic_compare_exchange_n(&rule->step_refs, &refs, refs - 1, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return;
    }
}

static void before_do_debug_inner(hook_fargs6_t *args, void *udata)
{
    struct pt_regs *regs;
    unsigned int esr, ec;
    pid_t tgid;
    struct pt_regs tmp;
    (void)udata;

    if (!p_probe_kernel_read)
        return;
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
    if (p_probe_kernel_read(&tmp, regs, sizeof(tmp)) != 0)
        return;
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
                    ec, esr, (unsigned long long)tmp.pc, (int)tgid);
        }
    }

    if (ec == KF_ESR_EC_STEP_LOW || ec == KF_ESR_EC_STEP_CUR) {
        /* XOL step completion: redirect back to vaddr+4 */
        uint64_t pc = tmp.pc;
        if (kf_log_n < KF_LOG_CAP) {
            kf_log_n++;
            pr_info("[kfrida] STEP_EXC pc=0x%llx xol_base=0x%llx\n",
                    (unsigned long long)pc, (unsigned long long)g_xol_base);
        }
        for (int i = 0; i < MAX_HW_HOOKS; i++) {
            if (g_hw_rules[i].active && g_xol_base) {
                if (pc == kf_xol_slot(i) + 4) {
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
                    hw_step_ref_done(&g_hw_rules[i]);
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
        pc = tmp.pc;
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
            /* Safety: our BRK with no live rule. Either the arm is still
             * preparing (metadata is complete, BRK just landed) or the
             * patch outlived its rule. The hook transit swallows the
             * origin on this kernel, so returning would re-execute the
             * BRK in a SILENT infinite loop (100% CPU + heat, no logs).
             * Step over it instead: loud, bounded, one-time. (Skips the
             * original instruction too — the hook is broken anyway at
             * this point; a crash here is preferable to a silent spin.)
             * `preparing` makes the read coherent: identity is written
             * before the plant, so a hit in that window still steps
             * over instead of touching a half-built rule. */
            if (r->vaddr == pc && r->orig_insn) {
                if (kf_log_n < KF_LOG_CAP) {
                    kf_log_n++;
                    if (__atomic_load_n(&r->preparing, __ATOMIC_ACQUIRE))
                        pr_info("[kfrida] PREPARING BRK at 0x%llx, stepping over\n",
                                (unsigned long long)pc);
                    else
                        pr_info("[kfrida] STALE BRK at 0x%llx (no live rule), stepping over\n",
                                (unsigned long long)pc);
                }
                regs->pc = pc + 4;
                args->skip_origin = 1;
                args->ret = 0;
            }
            return;
        }

        /* Capture x0-x3 always (x4-x7 shape nargs bookkeeping only). */
        x0 = tmp.regs[0];
        x1 = tmp.regs[1];
        x2 = tmp.regs[2];
        x3 = tmp.regs[3];
        lr = tmp.regs[30];
        (void)r->nargs;

        /* Stamped on EVERY hit, before any skip/write, because skip_origin redirects
         * pc to lr and overwrites x0 -- so a rule that was skipped still knows where
         * its caller resumed, and write_ret can be armed afterwards. */
        r->captured_lr = lr;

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

        /* Per-register writes, BEFORE the skip check so skip_origin still wins on
         * x0 -- the two are not exclusive, and a rule that sets both should get the
         * value the caller asked to be returned, not the one in the mask.
         *
         * regs, not tmp: tmp is a copy taken at entry for safety (a stale or freed
         * regs pointer is a nested-debug panic), and the exception return loads
         * regs. Writing tmp would change nothing the target can see. */
        if (r->write_mask) {
            int w;
            for (w = 0; w < 4; w++) {
                if (r->write_mask & (1u << w)) {
                    regs->regs[w] = r->write_vals[w];
                }
            }
        }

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
        if (__atomic_load_n(&r->closing, __ATOMIC_ACQUIRE)) {
            regs->pc = pc + 4;
            return;
        }
        __atomic_add_fetch(&r->step_refs, 1, __ATOMIC_ACQ_REL);
        if (__atomic_load_n(&r->closing, __ATOMIC_ACQUIRE) ||
            !__atomic_load_n(&r->active, __ATOMIC_ACQUIRE)) {
            hw_step_ref_done(r);
            regs->pc = pc + 4;
            return;
        }
        regs->pc = kf_xol_slot(slot);
        p_user_enable_single_step((void *)current);
        regs->pstate |= KF_PSTATE_SS_BIT;
    }
}

static void before_do_debug(hook_fargs6_t *args, void *udata)
{
    unsigned int state = __atomic_load_n(&g_dbg_reader_state,
                                          __ATOMIC_ACQUIRE);
    for (;;) {
        if ((state & KF_DBG_READER_MASK) == KF_DBG_READER_MASK)
            return;
        if (__atomic_compare_exchange_n(&g_dbg_reader_state, &state,
                                         state + 1, 0,
                                         __ATOMIC_ACQ_REL,
                                         __ATOMIC_ACQUIRE))
            break;
    }
    if (__atomic_load_n(&g_dbg_reader_state, __ATOMIC_ACQUIRE) &
        KF_DBG_READER_CLOSED) {
        __atomic_fetch_sub(&g_dbg_reader_state, 1, __ATOMIC_RELEASE);
        return;
    }
    before_do_debug_inner(args, udata);
    __atomic_fetch_sub(&g_dbg_reader_state, 1, __ATOMIC_RELEASE);
}

static void after_do_debug(hook_fargs6_t *args, void *udata)
{
    (void)args;
    (void)udata;
}

static int dbg_hook_ensure(void)
{
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE))
        return -1;
    if (g_dbg_hooked) {
        dbg_gate_reopen();
        return 0;
    }
    if (!g_dbg_except_addr)
        return -1;
    {
        hook_err_t err = hook_wrap(g_dbg_except_addr, 3,
                                   (void *)before_do_debug,
                                   (void *)after_do_debug, 0);
        if (!err) {
            g_dbg_hooked = 1;
            dbg_gate_reopen();
            pr_info("[kfrida] hooked do_debug_exception at %p\n", g_dbg_except_addr);
            return 0;
        }
        pr_info("[kfrida] hook_wrap(do_debug_exception) failed: %d, trying kprobe fallback\n", (int)err);
    }
    /* Kprobe fallback: hook_wrap fails on C functions with complex prologues.
     * Kprobes use the kernel's breakpoint framework which handles relocation. */
    if (!g_dbg_kprobe && p_register_kprobe && p_unregister_kprobe) {
        g_dbg_kp.pre_handler = kf_dbg_kprobe_pre;
        int rc = p_register_kprobe(&g_dbg_kp);
        if (rc == 0) {
            g_dbg_kprobe = 1;
            g_dbg_hooked = 1;
            dbg_gate_reopen();
            pr_info("[kfrida] kprobe fallback: hooked do_debug_exception\n");
            return 0;
        }
        pr_info("[kfrida] kprobe fallback failed: %d\n", rc);
    }
    return -1;
}

static void dbg_hook_remove(void)
{
    if (hw_step_refs_total())
        return;
    if (!g_dbg_hooked || !g_dbg_except_addr)
        return;
    if (g_dbg_kprobe) {
        if (p_unregister_kprobe)
            p_unregister_kprobe(&g_dbg_kp);
        g_dbg_kprobe = 0;
    } else {
        hook_unwrap(g_dbg_except_addr, (void *)before_do_debug, (void *)after_do_debug);
    }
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
static unsigned long kfrida_lookup(const char *name);
static void kfrida_sym_query(const char *name, char *resp, int resplen);

/* Persistent single hw execution breakpoint (hwpbarm / hwpboff). */
static void *g_hwpb_evt;
static int g_hwpb_nohook;
static struct task_struct *g_hwpb_task;
static unsigned long g_hwpb_vaddr;

        /* perf_event_open syscall invoked from the KPM.
 *
 * Why the syscall and not register_user_hw_breakpoint():
 * the syscall path is proven working on this device from userspace
 * (300/300 hits at attr.size=136, and 72k+ hits cross-process), while the
 * kernel-API path returns -ENOSYS here. Disassembly of the vendor kernel
 * shows its perf core reads attr through a layout that does not match
 * upstream's, so the kernel helper validates fields our struct cannot
 * satisfy. Going through the syscall uses the same perf_copy_attr() path
 * that already works, with no dependence on the vendor's internal layout. */
static long kf_perf_event_open_sys(struct kf_perf_attr *attr, int pid, int cpu,
                                    int group, unsigned long flags)
{
    register long x0 __asm__("x0") = (long)attr;
    register long x1 __asm__("x1") = pid;
    register long x2 __asm__("x2") = cpu;
    register long x3 __asm__("x3") = group;
    register long x4 __asm__("x4") = flags;
    register long x8 __asm__("x8") = 241; /* __NR_perf_event_open on arm64 */
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
                     : "memory");
    return x0;
}

static long kfrida_control0(const char *args, char *__user out_msg, int outlen)
{
    char resp[2048];
    int control_locked = 0;
    int lock_expected = 0;
    k_memset(resp, 0, sizeof(resp));

    if (!args || !*args) {
        k_strncpy(resp, "ERR: empty command\n", sizeof(resp));
        goto send_resp;
    }

    if (!__atomic_compare_exchange_n(&g_control_lock, &lock_expected, 1, 0,
                                     __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        k_strncpy(resp, "ERR: control busy\n", sizeof(resp));
        goto send_resp;
    }
    control_locked = 1;

    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE) &&
        k_strcmp(args, "status")) {
        k_strncpy(resp, "ERR: module shutting down\n", sizeof(resp));
        goto send_resp;
    }

    if (!k_strncmp(args, "hwpbarm ", 8)) {
        /* Register AND enable a hw execution breakpoint on the target task.
         * The event is kept alive in a global so it stays programmed; the
         * task_struct reference is intentionally retained for the same
         * reason. unregister via "hwpboff". */
        int pid = 0;
        unsigned long vaddr = 0;
        const char *q = args + 8;
        struct task_struct *task = 0;
        struct kf_perf_attr attr;
        void *evt;

        while (*q == ' ') q++;
        pid = k_strtol(q);
        while (*q && *q != ' ') q++;
        while (*q == ' ') q++;
        vaddr = k_strtoull_hex(q);

        if (!p_register_user_hw_bp || !p_unregister_hw_bp || !p_perf_event_enable) {
            k_strncpy(resp, "ERR: hw-bp symbols unresolved\n", sizeof(resp));
            goto send_resp;
        }
        if (g_hwpb_evt) {
            k_strncpy(resp, "ERR: already armed\n", sizeof(resp));
            goto send_resp;
        }
        if (!pid || !vaddr) {
            k_strncpy(resp, "ERR: need <pid> <hexaddr>\n", sizeof(resp));
            goto send_resp;
        }

        task = p_find_get_task_by_vpid ? p_find_get_task_by_vpid(pid) : 0;
        if (!task) {
            k_strncpy(resp, "ERR: no task\n", sizeof(resp));
            goto send_resp;
        }

        k_memset(&attr, 0, sizeof(attr));
        attr.type = KF_PERF_TYPE_BREAKPOINT;
        attr.size = 136;
        attr.bp_addr = vaddr;
        attr.bp_len = KF_HW_BP_LEN_4;
        attr.bp_type = KF_HW_BP_X;
        /* bit0 disabled = 0  ->  event is ENABLED on creation */
        attr.flags = KF_PERF_FLAG_EXCLUDE_KERNEL | KF_PERF_FLAG_EXCLUDE_HV;

        evt = p_register_user_hw_bp(&attr, (void *)kf_bp_overflow, 0, task);
        if (!evt || kf_is_err(evt)) {
            char t[24];
            k_utoa_hex((uint64_t)(long)evt, t);
            k_strncpy(resp, "ERR: register failed evt=", sizeof(resp));
            k_strncat(resp, t, sizeof(resp));
            k_strncat(resp, "\n", sizeof(resp));
            if (task && p_put_task_struct) p_put_task_struct(task);
            goto send_resp;
        }

        /* perf_event_enable() is void on this kernel - do not read a value. */
        if (p_perf_event_enable) p_perf_event_enable(evt);

        g_hwpb_evt = evt;
        g_hwpb_task = task;
        g_hwpb_vaddr = vaddr;

        {
            char t[24];
            k_utoa_hex(vaddr, t);
            k_strncpy(resp, "OK: armed+enabled at ", sizeof(resp));
            k_strncat(resp, t, sizeof(resp));
            k_strncat(resp, "\n", sizeof(resp));
        }
        goto send_resp;
    }

    if (!k_strncmp(args, "hwpbnohook", 10)) {
        g_hwpb_nohook = !g_hwpb_nohook;
        k_strncpy(resp, g_hwpb_nohook ? "OK: next arm uses handler=NULL\n"
                                      : "OK: next arm uses overflow handler\n",
                  sizeof(resp));
        goto send_resp;
    }

    if (!k_strncmp(args, "hwpbdiag", 8)) {
        /* Read the perf_event's live state to find out WHY an armed
         * breakpoint never fires. Offsets computed from the real
         * struct perf_event in linux v4.19 include/linux/perf_event.h. */
        char t[24];
        unsigned long e = (unsigned long)g_hwpb_evt;

        if (!e) {
            k_strncpy(resp, "ERR: nothing armed\n", sizeof(resp));
            goto send_resp;
        }

        /* Locate attr empirically by finding our known bp_addr, then read type/size
         * relative to that. Upstream's offset does not hold on this vendor
         * kernel, and guessing has cost more time than measuring. */
        {
            unsigned long want = g_hwpb_vaddr;
            int found = 0;
            for (int off = 32; off < 768 && !found; off += 8) {
                if (*(uint64_t *)(e + off) != (uint64_t)want) continue;
                unsigned long a = off - 56;   /* bp_addr is @attr+56 */
                k_utoa_hex((uint64_t)off, t);
                k_strncpy(resp, "OK: evt=", sizeof(resp));
                k_utoa_hex(e, t);
                k_strncat(resp, " attr@", sizeof(resp));
                k_utoa_hex((uint64_t)a, t);
                k_strncat(resp, " type=", sizeof(resp));
                k_utoa_hex((uint64_t)(*(unsigned int *)(e + a)), t);
                k_strncat(resp, t, sizeof(resp));
                k_strncat(resp, " size=", sizeof(resp));
                k_utoa_hex((uint64_t)(*(unsigned int *)(e + a + 4)), t);
                k_strncat(resp, t, sizeof(resp));
                k_strncat(resp, " flags=", sizeof(resp));
                k_utoa_hex(*(uint64_t *)(e + a + 40), t);
                k_strncat(resp, t, sizeof(resp));
                k_strncat(resp, " bp_type=", sizeof(resp));
                k_utoa_hex((uint64_t)(*(unsigned int *)(e + a + 52)), t);
                k_strncat(resp, t, sizeof(resp));
                k_strncat(resp, " bp_len=", sizeof(resp));
                k_utoa_hex(*(uint64_t *)(e + a + 64), t);
                k_strncat(resp, t, sizeof(resp));
                k_strncat(resp, "\n", sizeof(resp));
                found = 1;
            }
            if (!found)
                k_strncpy(resp, "OK: bp_addr not found in event\n", sizeof(resp));
        }
        goto send_resp;
    }

    if (!k_strncmp(args, "hwpboff", 7)) {
        if (!g_hwpb_evt) {
            k_strncpy(resp, "OK: nothing armed\n", sizeof(resp));
            goto send_resp;
        }
        if (p_perf_event_disable) p_perf_event_disable(g_hwpb_evt);
        if (p_unregister_hw_bp) p_unregister_hw_bp(g_hwpb_evt);
        if (g_hwpb_task && p_put_task_struct) p_put_task_struct(g_hwpb_task);
        g_hwpb_evt = 0;
        g_hwpb_task = 0;
        k_strncpy(resp, "OK: disarmed\n", sizeof(resp));
        goto send_resp;
    }

    if (!k_strncmp(args, "hwpbtest", 8)) {
        /* Capability probe: register a hw breakpoint for the TARGET task but
         * NEVER enable it, then unregister immediately. This exercises the full
         * arch_validate_hwbkp_settings / register_user_hw_breakpoint path without
         * planting a live trap, so it cannot fault the target.
         * Tells us definitively whether hw breakpoints work on this kernel. */
        int pid = 0;
        unsigned long vaddr = 0;
        const char *q = args + 8;
        struct task_struct *task = 0;
        struct kf_perf_attr attr;
        void *evt;
        int rc = 0;

        while (*q == ' ') q++;
        pid = k_strtol(q);
        while (*q && *q != ' ') q++;
        while (*q == ' ') q++;
        vaddr = k_strtoull_hex(q);

        if (!p_register_user_hw_bp || !p_unregister_hw_bp) {
            k_strncpy(resp, "ERR: hw-bp symbols unresolved\n", sizeof(resp));
            goto send_resp;
        }
        if (!pid || !vaddr) {
            k_strncpy(resp, "ERR: need <pid> <hexaddr>\n", sizeof(resp));
            goto send_resp;
        }

        task = p_find_get_task_by_vpid ? p_find_get_task_by_vpid(pid) : 0;
        if (!task) {
            k_strncpy(resp, "ERR: no task\n", sizeof(resp));
            goto send_resp;
        }

        k_memset(&attr, 0, sizeof(attr));
        attr.type = KF_PERF_TYPE_BREAKPOINT;
        attr.size = 136;
        attr.bp_addr = vaddr;
        attr.bp_len = KF_HW_BP_LEN_4;
        attr.bp_type = KF_HW_BP_X;
        attr.flags = KF_PERF_FLAG_EXCLUDE_KERNEL | KF_PERF_FLAG_EXCLUDE_HV;
        /* NOTE: disabled is bit0 of flags. Leave it SET so the breakpoint is
         * registered but never enabled -> no trap is ever taken. */

        evt = p_register_user_hw_bp(&attr, (void *)kf_bp_overflow, 0, task);
        if (kf_is_err(evt)) {
            rc = (long)evt;
            if (rc == 0) rc = -999;
        } else if (!evt) {
            rc = -998;
        } else {
            /* registered: undo it immediately, never enable */
            if (p_unregister_hw_bp) p_unregister_hw_bp(evt);
            rc = 0;
        }
        if (p_put_task_struct) p_put_task_struct(task);

        {
            char t[24];
            k_utoa_hex((uint64_t)rc, t);
            k_strncpy(resp, rc == 0 ? "OK: hw-bp registers (rc=0)\n"
                                    : "ERR: hw-bp register failed rc=",
                      sizeof(resp));
            if (rc != 0) {
                k_strncat(resp, t, sizeof(resp));
                k_strncat(resp, "\n", sizeof(resp));
            }
        }
        goto send_resp;
    }

    if (!k_strncmp(args, "sym ", 4)) {
        const char *nm = args + 4;
        while (*nm == ' ') nm++;
        kfrida_sym_query(nm, resp, sizeof(resp));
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
            void *new_mm = 0;
            int same_slot_replaced = 0;
            int target_mm_absent = 0;
            int target_mm_error = 0;
            int can_check_mm = p_find_get_task_by_vpid && p_get_task_mm &&
                               p_put_task_struct && p_mmput;
            if (!__task_pid_nr_ns || !can_check_mm) {
                k_strncpy(resp, "ERR: exact target identity APIs unavailable\n",
                          sizeof(resp));
                goto send_resp;
            }
            ntask = p_find_get_task_by_vpid((int)pid);
            if (ntask && kf_is_err(ntask))
                ntask = 0;
            if (!ntask) {
                k_strncpy(resp, "ERR: no such task (dead pid?)\n",
                          sizeof(resp));
            } else {
                /* A TID (non-leader) resolves via find_get_task_by_vpid
                 * but is NOT a valid hook identity: every match compares
                 * against the real TGID and would silently miss. Store
                 * PIDTYPE_TGID resolved from the task itself. */
                pid_t real = __task_pid_nr_ns((struct task_struct *)ntask,
                                             PIDTYPE_TGID, 0);
                if (real <= 0) {
                    p_put_task_struct(ntask);
                    k_strncpy(resp, "ERR: target identity unavailable; target retained\n",
                              sizeof(resp));
                    goto send_resp;
                }
                if (can_check_mm) {
                    new_mm = p_get_task_mm(ntask);
                    if (kf_is_err(new_mm)) {
                        target_mm_error = 1;
                        new_mm = 0;
                    } else if (!new_mm) {
                        target_mm_absent = 1;
                    }
                }
                if (p_put_task_struct)
                    p_put_task_struct(ntask);
                if (target_mm_error) {
                    k_strncpy(resp, "ERR: target mm lookup failed; target retained\n",
                              sizeof(resp));
                    goto send_resp;
                }
                if (g_target_tgid != 0 && g_target_tgid == real &&
                    !can_check_mm) {
                    k_strncpy(resp, "ERR: cannot verify target mm; target retained\n",
                              sizeof(resp));
                    goto send_resp;
                }
                if (g_target_tgid != 0) {
                    xol_cancel_all();
                    if (xol_drain() != 0) {
                        if (new_mm && p_mmput)
                            p_mmput(new_mm);
                        k_strncpy(resp, "ERR: previous XOL cleanup failed; target retained\n",
                                  sizeof(resp));
                        goto send_resp;
                    }
                    if (kf_exec_drain() != 0) {
                        if (new_mm && p_mmput)
                            p_mmput(new_mm);
                        k_strncpy(resp, "ERR: previous exec cleanup failed; target retained\n",
                                  sizeof(resp));
                        goto send_resp;
                    }
                }
                if (g_target_tgid != 0 && g_target_tgid == real &&
                    (!new_mm || new_mm != g_target_mm))
                    same_slot_replaced = 1;
                if (g_target_tgid != 0 &&
                    (g_target_tgid != real || same_slot_replaced)) {
                    pr_info("[kfrida] attach switch: cleaning previous target %d first\n",
                            (int)g_target_tgid);
                    if (hw_clear_all_rules() != 0) {
                        if (new_mm && p_mmput)
                            p_mmput(new_mm);
                        k_strncpy(resp, "ERR: previous rule cleanup failed; target retained\n",
                                  sizeof(resp));
                        goto send_resp;
                    }
                    if (hw_step_refs_total()) {
                        if (new_mm && p_mmput)
                            p_mmput(new_mm);
                        k_strncpy(resp, "ERR: previous step cleanup incomplete; target retained\n",
                                  sizeof(resp));
                        goto send_resp;
                    }
                    perf_clear_all();
                    remove_all_syscall_hooks();
                    if (g_target_mm && p_mmput)
                        p_mmput(g_target_mm);
                    g_target_mm = 0;
                    g_target_tgid = 0;
                }
                if (g_target_mm && p_mmput)
                    p_mmput(g_target_mm);
                g_target_mm = new_mm;
                new_mm = 0;
                g_target_tgid = real;
                /* Hold a task reference so the perf hw-bp worker can name
                 * the target task while it borrows the target's mm. */
                if (g_target_task && p_put_task_struct)
                    p_put_task_struct(g_target_task);
                g_target_task = 0;
                if (p_find_get_task_by_vpid)
                    g_target_task = p_find_get_task_by_vpid((int)real);
                reuse_warned = 0;
                if (target_mm_absent) {
                    g_target_mm = 0;
                    g_target_tgid = 0;
                    k_strncpy(resp, "ERR: target has no mm\n", sizeof(resp));
                    goto send_resp;
                }
                if (!g_target_mm && p_find_get_task_by_vpid && p_get_task_mm && p_mmput) {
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
        xol_cancel_all();
        if (xol_drain() != 0) {
            k_strncpy(resp, "ERR: XOL cleanup failed; target retained\n",
                      sizeof(resp));
            goto send_resp;
        }
        if (kf_exec_drain() != 0) {
            k_strncpy(resp, "ERR: exec cleanup failed; target retained\n",
                      sizeof(resp));
            goto send_resp;
        }
        if (hw_clear_all_rules() != 0) {
            k_strncpy(resp, "ERR: rule cleanup failed; target retained\n",
                      sizeof(resp));
            goto send_resp;
        }
        if (hw_step_refs_total()) {
            k_strncpy(resp, "ERR: step cleanup incomplete; target retained\n",
                      sizeof(resp));
            goto send_resp;
        }
        perf_clear_all();
        dbg_hook_remove();
        remove_all_syscall_hooks();
        /* L4: MDSCR was enabled system-wide by the first hook_hw; detach
         * leaves no users, so restore now (not only at unload).
         * Compiled out with the rest of the MDSCR path -- see the
         * prohibition at KF_MDSCR_WANT. */
#if KF_ALLOW_MDSCR_PROGRAMMING
        kf_mdscr_restore_all();
#endif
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
                } else if (!g_target_mm || !p_find_get_task_by_vpid ||
                           !p_get_task_mm || !p_mmput || !p_put_task_struct ||
                           !p_access_remote_vm) {
                k_strncpy(resp, "ERR: remote-write API unavailable\n", sizeof(resp));
            } else {
                void *task = p_find_get_task_by_vpid((int)g_target_tgid);
                if (!task || kf_is_err(task)) {
                    k_strncpy(resp, "ERR: target task gone\n", sizeof(resp));
                } else {
                    void *mm = hw_target_mm(task);
                    if (!mm || mm != g_target_mm) {
                        hw_release_mm(mm);
                        p_put_task_struct(task);
                        k_strncpy(resp, "ERR: target mm unavailable or changed\n",
                                  sizeof(resp));
                    } else {
                        int wr = p_access_remote_vm(
                            mm, (unsigned long)vaddr, buf, nbytes,
                            KF_FOLL_WRITE | KF_FOLL_FORCE);
                        hw_release_mm(mm);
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
            } else if (slot == -4) {
                k_strncpy(resp, "ERR: debug hook unavailable\n", sizeof(resp));
            } else if (slot == KF_ARM_BUSY) {
                k_strncpy(resp, "ERR: address held by a pending arm; not hooked\n",
                          sizeof(resp));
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
            } else if (slot == -4) {
                k_strncpy(resp, "ERR: debug hook unavailable\n", sizeof(resp));
            } else if (slot == KF_ARM_BUSY) {
                k_strncpy(resp, "ERR: address held by a pending arm; not hooked\n",
                          sizeof(resp));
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
             * slot (task ref + live event + debug register) leaks.
             * Reserved (pending-arm) rules count too: they can still own
             * a planted BRK that only unhook_func knows how to undo. */
            int had_hw = hw_find_reserved(vaddr) != 0;
            int had_perf = 0;
            int r1;
            int r2;
            for (int i = 0; i < MAX_PERF_BP; i++) {
                if (g_perf_bp[i].active && g_perf_bp[i].vaddr == vaddr) {
                    had_perf = 1;
                    break;
                }
            }
            r1 = had_hw ? hw_unarm(vaddr) : -1;
            r2 = had_perf ? perf_unarm(vaddr) : -1;
            if ((had_hw || had_perf) && (!had_hw || r1 == 0) &&
                (!had_perf || r2 == 0)) {
                char hbuf[32];
                k_utoa_hex(vaddr, hbuf);
                k_strncpy(resp, "OK: unhooked hw breakpoint at ", sizeof(resp));
                k_strncat(resp, hbuf, sizeof(resp));
                k_strncat(resp, "\n", sizeof(resp));
                pr_info("[kfrida] unhooked HW hook at 0x%llx\n", (unsigned long long)vaddr);
            } else if (had_hw || had_perf) {
                k_strncpy(resp, "ERR: hw cleanup incomplete\n", sizeof(resp));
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
    } else if (!k_strncmp(args, "write_reg ", 10)) {
        /* "write_reg <hex_addr> <reg> <value>" -- set ONE register of an armed
         * rule, in place, exactly as spoof_func does. The handler applies the mask
         * before the instruction at vaddr runs, so this is what the FUNCTION sees.
         *
         * reg is 0..3. Beyond that it is refused here rather than masked off
         * silently: a caller asking for x20 and quietly getting nothing is worse
         * than being told the limit. */
        const char *p = args + 10;
        uint64_t vaddr = k_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        /* Parse into a LONG and range-check BEFORE narrowing. `(int)k_parse_num(...)`
         * truncated first, so `write_reg <addr> 4294967296 <val>` -- 2^32 -- became
         * reg 0 and wrote x0, which is the register a caller was trying NOT to touch.
         * A register index that is out of range has to be refused, not aliased onto a
         * valid one. */
        long regl = k_parse_num(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        uint64_t val = k_strtoull_hex(p);      /* hex only: see the 18-digit clamp */
        struct hw_rule *r = hw_find_rule(vaddr);
        if (!r) {
            k_strncpy(resp, "ERR: hw address not hooked\n", sizeof(resp));
        } else if (regl < 0 || regl > 3) {
            k_strncpy(resp, "ERR: reg must be 0..3 (x0..x3)\n", sizeof(resp));
        } else {
            int reg = (int)regl;
            /* VALUE FIRST, THEN MASK. The hit path tests the mask bit and only then
             * reads the value, so setting the mask first would leave a window where
             * the bit is set and the value is still the previous rule's -- a slot is
             * reused, so that value belongs to a different function. */
            r->write_vals[reg] = val;
            __atomic_or_fetch(&r->write_mask, 1u << reg, __ATOMIC_RELEASE);
            char rbuf[40], nb[4];
            /* k_utoa_hex already prefixes 0x, so the label must not add another:
             * "0x0xbeef0000cafe" is what came out of the first run. */
            k_utoa_hex(val, rbuf);
            nb[0] = (char)('0' + reg);
            nb[1] = '\0';
            k_strncpy(resp, "OK: x", sizeof(resp));
            k_strncat(resp, nb, sizeof(resp));
            k_strncat(resp, " = ", sizeof(resp));
            k_strncat(resp, rbuf, sizeof(resp));
            k_strncat(resp, "\n", sizeof(resp));
        }
    } else if (!k_strncmp(args, "write_ret ", 10)) {
        /* "write_ret <entry_addr> <hex_value>" -- overwrite x0 when the function
         * RETURNS. This is onLeave, and it is the piece the entry-side write_reg
         * cannot be: that one changes what the function SEES, this one changes what
         * the CALLER receives, with the body running in between.
         *
         * The mechanism is the same BRK the entry hook uses, at a different address.
         * r->captured_lr was stamped by the last hit, so the return address is known
         * without a second arming at the entry. Arming there and setting the write
         * means the trap fires as the caller resumes, overwrites x0, and the caller
         * proceeds with the value we chose.
         *
         * No .text is written beyond the two BRK instructions this module already
         * plants, which the XOL mechanism makes invisible to an integrity scan. */
        const char *p = args + 10;
        uint64_t vaddr = k_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        uint64_t val = k_strtoull_hex(p);
        struct hw_rule *r = hw_find_rule(vaddr);
        if (!r) {
            k_strncpy(resp, "ERR: hw address not hooked\n", sizeof(resp));
        } else if (!r->captured_lr) {
            /* Refused rather than armed at 0. An unwritten BRK at address 0 is a
             * trap in the unmapped low page, and the error names the actual cause. */
            k_strncpy(resp, "ERR: function not entered yet "
                            "(no return address captured)\n", sizeof(resp));
        } else {
            uint64_t ret = r->captured_lr;
            int slot = hw_arm(ret, 1);
            if (slot == -1) {
                k_strncpy(resp, "ERR: hw slots full\n", sizeof(resp));
            } else if (slot == -2) {
                k_strncpy(resp, "ERR: kernel refused hw breakpoint (remote patch failed)\n", sizeof(resp));
            } else if (slot == -3) {
                k_strncpy(resp, "ERR: first instruction not XOL-safe (branch/pc-rel/PAC/atomic/SIMD?)\n", sizeof(resp));
            } else if (slot == -4) {
                k_strncpy(resp, "ERR: debug hook unavailable\n", sizeof(resp));
            } else if (slot == KF_ARM_BUSY) {
                k_strncpy(resp, "ERR: address held by a pending arm; not hooked\n",
                          sizeof(resp));
            } else {
                struct hw_rule *r2 = &g_hw_rules[slot];
                /* Value before mask, same reason as write_reg. */
                r2->write_vals[0] = val;
                r2->write_mask |= 1u;
                char abuf[40], rbuf[40];
                k_utoa_hex(ret, abuf);
                k_utoa_hex(val, rbuf);
                k_strncpy(resp, "OK: return hooked at ", sizeof(resp));
                k_strncat(resp, abuf, sizeof(resp));
                k_strncat(resp, ", x0 = ", sizeof(resp));
                k_strncat(resp, rbuf, sizeof(resp));
                k_strncat(resp, "\n", sizeof(resp));
            }
        }
    } else if (!k_strcmp(args, "list_hw")) {
        int any = 0;
        k_strncpy(resp, "", sizeof(resp));
        for (int i = 0; i < MAX_HW_HOOKS; i++) {
            if (!g_hw_rules[i].active) continue;
            any = 1;
            char abuf[32], hbuf[32], sbuf[32], kbuf[32], ibuf[32], mbuf[32];
            k_ltoa(i, ibuf);
            k_utoa_hex(g_hw_rules[i].vaddr, abuf);
            k_ltoa((long)g_hw_rules[i].hits, hbuf);
            k_ltoa(g_hw_rules[i].spoof_retval, sbuf);
            k_ltoa(g_hw_rules[i].skip_origin, kbuf);
            k_utoa_hex(g_hw_rules[i].write_mask, mbuf);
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
            /* The write mask, because a rule that rewrites registers is otherwise
             * indistinguishable from a read-only one, and "the function is
             * misbehaving" is a much harder question without it. */
            k_strncat(resp, " wmask=", sizeof(resp));
            k_strncat(resp, mbuf, sizeof(resp));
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
         * MDSCR_EL1: MDE = bit15 (monitor debug exceptions for breakpoints).
         *
         * FORBIDDEN ON THIS DEVICE: this reads MDSCR_EL1 and DBGBCR0_EL1, which is
         * the same prohibition as writing them (it panicked the phone on
         * 2026-10-03). ID_AA64DFR0_EL1 is NOT forbidden -- it is a capability
         * register, not a debug register -- so the capability half of the
         * readout survives; only the forbidden two are compiled out. Compiled out
         * with everything else by default.
         */
#if KF_ALLOW_MDSCR_PROGRAMMING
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
#else
        /* The capability half is NOT forbidden, so it still answers the question
         * the command exists for: how many hardware breakpoint slots does this
         * CPU have? ID_AA64DFR0: BRPs = bits[15:12], WRPs = bits[23:20]. */
        {
            uint64_t dfr0 = 0;
            char dbuf[32];
            __asm__ volatile("mrs %0, ID_AA64DFR0_EL1" : "=r"(dfr0));
            k_utoa_hex(dfr0, dbuf);
            k_strncpy(resp, "BPINFO dfr0=", sizeof(resp));
            k_strncat(resp, dbuf, sizeof(resp));
            k_strncat(resp, "\n", sizeof(resp));
            k_strncat(resp, "    (mdscr and bcr0 are omitted: reading MDSCR_EL1 "
                            "and DBGBCR0_EL1 is forbidden on this device -- it "
                            "panicked the phone on 2026-10-03)\n", sizeof(resp));
        }
#endif /* KF_ALLOW_MDSCR_PROGRAMMING */
    } else if (!k_strcmp(args, "hwb_regs")) {
        /* Snapshot DBGBVR/BCR on all CPUs (read-only).
         *
         * FORBIDDEN ON THIS DEVICE: reading DBGBVR<n>_EL1 / DBGBCR<n>_EL1 is part of
         * the same prohibition as writing MDSCR_EL1 (which panicked the phone on
         * 2026-10-03). Compiled out with everything else. */
#if KF_ALLOW_MDSCR_PROGRAMMING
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
#else
        k_strncpy(resp, "ERR: hwb_regs reads DBGBVR/DBGBCR_EL1, which is forbidden on "
                        "this device (it panicked the phone on 2026-10-03). Rebuild "
                        "with -DKF_ALLOW_MDSCR_PROGRAMMING=1 if you have a device where "
                        "that is safe.\n", sizeof(resp));
#endif /* KF_ALLOW_MDSCR_PROGRAMMING */
    } else if (!k_strncmp(args, "bp_regs", 7)) {
        /* Read MDSCR_EL1 + DBGBCR/DBGBVR to see whether the breakpoint is
         * actually programmed on this CPU. Run on the CPU that has the
         * game's thread; the result is in dmesg.
         *
         * FORBIDDEN ON THIS DEVICE: reading DBGBCR<n>_EL1 and DBGBVR<n>_EL1 is
         * part of the same prohibition as writing MDSCR_EL1, which panicked the
         * phone on 2026-10-03. Compiled OUT unless someone builds with
         * -DKF_ALLOW_MDSCR_PROGRAMMING=1 and says why. */
#if KF_ALLOW_MDSCR_PROGRAMMING
        kf_dump_debug_regs();
        k_strncpy(resp, "OK: debug regs dumped (see dmesg)\n", sizeof(resp));
#else
        k_strncpy(resp, "ERR: bp_regs reads DBGBCR/DBGBVR/MDSCR_EL1, which is "
                        "forbidden on this device (it panicked the phone on "
                        "2026-10-03). Rebuild with -DKF_ALLOW_MDSCR_PROGRAMMING=1 "
                        "if you have a device where that is safe.\n", sizeof(resp));
#endif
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
    if (control_locked)
        __atomic_store_n(&g_control_lock, 0, __ATOMIC_RELEASE);
    if (out_msg && outlen > 0) {
        int len = k_strlen(resp);
        if (len >= outlen) len = outlen - 1;
        compat_copy_to_user(out_msg, resp, len + 1);
    }
    return 0;
}

static unsigned long kfrida_lookup(const char *name)
{
    unsigned long addr = kallsyms_lookup_name(name);
    if (addr && (addr & 0x8000000000000000UL))
        return addr;
    addr = symbol_lookup_name(name);
    if (addr && (addr & 0x8000000000000000UL))
        return addr;
    return 0;
}

/* Resolve an arbitrary kernel symbol by name and report its address.
 * Used to discover which interception primitives this kernel actually has,
 * instead of inferring from kernel config. */
static void kfrida_sym_query(const char *name, char *resp, int resplen)
{
    unsigned long a1 = kfrida_lookup(name);
    unsigned long a2 = symbol_lookup_name(name);
    k_strncpy(resp, "", resplen);
    k_strncat(resp, name, resplen);
    /* kfrida_lookup() tries kallsyms_lookup_name() first and falls back to
     * symbol_lookup_name(), so "resolved=" is the honest label here: it does not
     * disclose which of the two provided the address. */
    k_strncat(resp, " resolved=", resplen);
    if (a1) {
        char t[24];
        k_utoa_hex(a1, t);
        k_strncat(resp, t, resplen);
    } else {
        k_strncat(resp, "NULL", resplen);
    }
    k_strncat(resp, " kp=", resplen);
    if (a2) {
        char t[24];
        k_utoa_hex(a2, t);
        k_strncat(resp, t, resplen);
    } else {
        k_strncat(resp, "NULL", resplen);
    }
    k_strncat(resp, "\n", resplen);
}

static long kfrida_init(const char *args, const char *event, void *__user reserved)
{
    (void)args;
    (void)event;
    (void)reserved;
    __atomic_store_n(&g_shutdown, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_control_lock, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_dbg_reader_state, 0, __ATOMIC_RELAXED);
    __task_pid_nr_ns = (typeof(__task_pid_nr_ns))kfrida_lookup("__task_pid_nr_ns");
    /* HW-bp engine: resolve the kernel's breakpoint core. If missing,
     * hook_func reports ERR (kernel refused) instead of a silent no-op. */
    p_access_remote_vm =
        (typeof(p_access_remote_vm))kfrida_lookup("access_remote_vm");
    p_get_task_mm =
        (typeof(p_get_task_mm))kfrida_lookup("get_task_mm");
    p_find_get_task_by_vpid =
        (typeof(p_find_get_task_by_vpid))kfrida_lookup("find_get_task_by_vpid");
    p_put_task_struct =
        (typeof(p_put_task_struct))kfrida_lookup("put_task_struct");
    p_mmput =
        (typeof(p_mmput))kfrida_lookup("mmput");
    p_probe_kernel_write =
        (typeof(p_probe_kernel_write))kfrida_lookup("probe_kernel_write");
    p_probe_kernel_read =
        (typeof(p_probe_kernel_read))kfrida_lookup("probe_kernel_read");
    if (!p_put_task_struct) {
        if (kp_task_compat_init(p_probe_kernel_read) == 0)
            p_put_task_struct = kp_put_task_struct;
    }
    p_probe_user_write =
        (typeof(p_probe_user_write))kfrida_lookup("probe_user_write");
    p_get_cpu =
        (typeof(p_get_cpu))kfrida_lookup("get_cpu");
    p_put_cpu =
        (typeof(p_put_cpu))kfrida_lookup("put_cpu");
    p_vm_mmap =
        (typeof(p_vm_mmap))kfrida_lookup("vm_mmap");
    p_flush_icache_range =
        (typeof(p_flush_icache_range))kfrida_lookup("flush_icache_range");
    if (!p_flush_icache_range)
        p_flush_icache_range =
            (typeof(p_flush_icache_range))kfrida_lookup("__flush_icache_range");
    p_use_mm_k =
        (typeof(p_use_mm_k))kfrida_lookup("use_mm");
    p_unuse_mm_k =
        (typeof(p_unuse_mm_k))kfrida_lookup("unuse_mm");
    p_kthread_create_on_node =
        (typeof(p_kthread_create_on_node))kfrida_lookup("kthread_create_on_node");
    p_wake_up_process =
        (typeof(p_wake_up_process))kfrida_lookup("wake_up_process");
    p_kthread_stop =
        (typeof(p_kthread_stop))kfrida_lookup("kthread_stop");
    p_schedule =
        (typeof(p_schedule))kfrida_lookup("schedule");
    p_filp_open =
        (typeof(p_filp_open))kfrida_lookup("filp_open");
    p_filp_close =
        (typeof(p_filp_close))kfrida_lookup("filp_close");
    p_user_enable_single_step =
        (typeof(p_user_enable_single_step))kfrida_lookup("user_enable_single_step");
    p_user_disable_single_step =
        (typeof(p_user_disable_single_step))kfrida_lookup("user_disable_single_step");
    p_register_user_hw_bp =
        (typeof(p_register_user_hw_bp))kfrida_lookup("register_user_hw_breakpoint");
    p_unregister_hw_bp =
        (typeof(p_unregister_hw_bp))kfrida_lookup("unregister_hw_breakpoint");
    p_perf_event_disable =
        (typeof(p_perf_event_disable))kfrida_lookup("perf_event_disable");
    p_perf_event_enable =
        (typeof(p_perf_event_enable))kfrida_lookup("perf_event_enable");
    p_hw_breakpoint_slots =
        (typeof(p_hw_breakpoint_slots))kfrida_lookup("hw_breakpoint_slots");
    p_on_each_cpu =
        (typeof(p_on_each_cpu))kfrida_lookup("on_each_cpu");
    p_register_die_notifier =
        (typeof(p_register_die_notifier))kfrida_lookup("register_die_notifier");
    p_unregister_die_notifier =
        (typeof(p_unregister_die_notifier))kfrida_lookup("unregister_die_notifier");
    p_register_kprobe =
        (typeof(p_register_kprobe))kfrida_lookup("register_kprobe");
    p_unregister_kprobe =
        (typeof(p_unregister_kprobe))kfrida_lookup("unregister_kprobe");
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
    g_dbg_except_addr = (void *)kfrida_lookup("do_debug_exception");
    /* NOTE: no copy_to_user resolution needed — the KPM compat table
     * already provides compat_copy_to_user ("copy_to_user" itself is an
     * arch inline, absent from kallsyms). */
    if (p_access_remote_vm && p_get_task_mm && p_find_get_task_by_vpid &&
        p_mmput && p_vm_mmap && p_flush_icache_range && p_use_mm_k &&
        p_unuse_mm_k && p_kthread_create_on_node && p_wake_up_process &&
        p_kthread_stop && p_schedule && p_filp_open && p_filp_close &&
        p_user_enable_single_step && p_user_disable_single_step &&
        g_dbg_except_addr) {
        pr_info("[kfrida] BRK+XOL engine resolved, function hooks lazy\n");
    } else {
        pr_info("[kfrida] BRK+XOL engine incomplete (rmvm=%p mm=%p mmput=%p find=%p vmmap=%p icache=%p usemm=%p/%p kthread=%p/%p/%p sched=%p filp=%p/%p ss=%p/%p dbg=%p), hook_func will fail\n",
                p_access_remote_vm, p_get_task_mm, p_mmput,
                p_find_get_task_by_vpid, p_vm_mmap, p_flush_icache_range,
                p_use_mm_k, p_unuse_mm_k, p_kthread_create_on_node,
                p_wake_up_process, p_kthread_stop, p_schedule,
                p_filp_open, p_filp_close, p_user_enable_single_step,
                p_user_disable_single_step, g_dbg_except_addr);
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
    int failures;
    int lock_expected = 0;
    int acquired = 0;
    (void)reserved;
    for (unsigned long tries = KF_WORK_WAIT_BUDGET; tries; tries--) {
        if (__atomic_compare_exchange_n(&g_control_lock, &lock_expected, 1, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            acquired = 1;
            break;
        }
        hw_cleanup_wait(tries);
    }
    if (!acquired)
        return -1;
    __atomic_store_n(&g_shutdown, 1, __ATOMIC_RELEASE);
    xol_cancel_all();
    if (xol_drain() != 0) {
        pr_info("[kfrida] exit failed: XOL cleanup incomplete, state retained\n");
        goto fail;
    }
    if (kf_exec_drain() != 0) {
        pr_info("[kfrida] exit failed: exec cleanup incomplete, state retained\n");
        goto fail;
    }
    failures = 1;
    for (unsigned long tries = KF_EXIT_RETRY_BUDGET; tries; tries--) {
        failures = hw_clear_all_rules();
        if (!failures)
            break;
        if (p_schedule)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    if (failures) {
        pr_info("[kfrida] exit failed: rule cleanup incomplete, hooks retained\n");
        goto fail;
    }
    if (hw_step_refs_total()) {
        pr_info("[kfrida] exit failed: step cleanup incomplete, hooks retained\n");
        goto fail;
    }
    /* Backstop only: the normal flow unregisters at detach (lazy
     * registration), so this is skipped and unload stays instant.
     * Unloading while attached still pays synchronize_rcu here. */
    kf_die_off();
    remove_all_syscall_hooks();
    dbg_hook_remove();
    perf_clear_all();
#if KF_ALLOW_MDSCR_PROGRAMMING
    kf_mdscr_restore_all();
#endif
    if (g_target_mm && p_mmput)
        p_mmput(g_target_mm);
    g_target_mm = 0;
    g_target_tgid = 0;
    __atomic_store_n(&g_control_lock, 0, __ATOMIC_RELEASE);
    pr_info("[kfrida] unloaded cleanly, all hooks removed\n");
    return 0;
fail:
    __atomic_store_n(&g_shutdown, 0, __ATOMIC_RELEASE);
    dbg_gate_reopen();
    hw_rules_reopen();
    __atomic_store_n(&g_control_lock, 0, __ATOMIC_RELEASE);
    return -1;
}

KPM_INIT(kfrida_init);
KPM_CTL0(kfrida_control0);
KPM_EXIT(kfrida_exit);
