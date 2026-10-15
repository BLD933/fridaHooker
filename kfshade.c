#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <log.h>
#include <kallsyms.h>
#include <symbol.h>
#include <linux/printk.h>
#include <linux/uaccess.h>
#include <syscall.h>
#include <kputils.h>
#include <asm/current.h>
#include <asm/ptrace.h>

/* kprobes.h not in KPM include path — declare what we need directly */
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

#ifdef KSH_LAB_TASK_LOOKUP
#define KSH_FAULT_DIAG 1
KPM_NAME("kfshade_lab");
#else
#define KSH_FAULT_DIAG 0
KPM_NAME("kfshade");
#endif
KPM_VERSION("0.2.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("kfrida");
KPM_DESCRIPTION("PTE split-view shadow execution");

/* ---- local libc ---- */
static int ksh_strlen(const char *s)
{
    int n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static int ksh_strncmp(const char *a, const char *b, int n)
{
    if (!a || !b) return 1;
    if (n <= 0) return 0;
    while (n-- && *a && (*a == *b)) {
        if (n == 0 || *a == '\0') break;
        a++;
        b++;
    }
    return n < 0 ? 0 : (*(const unsigned char *)a - *(const unsigned char *)b);
}
static void ksh_strncpy(char *d, const char *s, int n)
{
    int i = 0;
    if (!d || !s || n <= 0) return;
    while (i < n - 1 && s[i]) { d[i] = s[i]; i++; }
    d[i] = '\0';
}
static void ksh_strncat(char *d, const char *s, int max)
{
    int dl = ksh_strlen(d), i = 0;
    if (!d || !s) return;
    while (s[i] && (dl + i < max - 1)) { d[dl + i] = s[i]; i++; }
    d[dl + i] = '\0';
}
static long ksh_strtol(const char *s)
{
    long v = 0;
    int neg = 0, ndig = 0;
    while (*s == ' ') s++;
    if (*s == '-') { neg = 1; s++; }
    while (*s >= '0' && *s <= '9' && ndig < 18) {
        v = v * 10 + (*s - '0');
        s++;
        ndig++;
    }
    return neg ? -v : v;
}
/* Strict tgid parse: the token must be non-empty digits. Prevents
 * empty/missing args from resolving to a neighboring number (e.g.
 * "shade-mmap  4096" must NOT attach to pid 4096). Returns tgid or -1. */
static long ksh_parse_tgid(const char *s)
{
    unsigned long long v = 0;
    int digits = 0;
    if (!s)
        return -1;
    while (*s == ' ') s++;
    if (*s < '0' || *s > '9')
        return -1;
    while (*s >= '0' && *s <= '9') {
        unsigned int digit = (unsigned int)(*s - '0');
        if (v > (0x7fffffffULL - digit) / 10ULL)
            return -1;
        v = v * 10ULL + digit;
        s++;
        digits++;
    }
    if (!digits || !v || (*s && *s != ' '))
        return -1;
    return (long)v;
}
static int ksh_parse_tgid_strict(const char **sp, pid_t *out)
{
    const char *p;
    unsigned long long v = 0;
    int digits = 0;
    if (!sp || !*sp || !out)
        return -1;
    p = *sp;
    while (*p == ' ') p++;
    if (*p < '0' || *p > '9')
        return -1;
    while (*p >= '0' && *p <= '9') {
        unsigned int digit;
        if (digits >= 10)
            return -1;
        digit = (unsigned int)(*p - '0');
        if (v > (0x7fffffffULL - digit) / 10ULL)
            return -1;
        v = v * 10ULL + digit;
        p++;
        digits++;
    }
    if (!digits || !v || (*p && *p != ' '))
        return -1;
    *out = (pid_t)v;
    *sp = p;
    return 0;
}
static int ksh_strtoull_hex(const char *s, uint64_t *out)
{
    const char *p = s;
    uint64_t v = 0;
    int digits = 0;
    if (!s || !out)
        return -1;
    *out = 0;
    while (*p == ' ') p++;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        p += 2;
    while (*p) {
        uint64_t digit;
        if (*p >= '0' && *p <= '9')
            digit = (uint64_t)(*p - '0');
        else if (*p >= 'a' && *p <= 'f')
            digit = (uint64_t)(*p - 'a' + 10);
        else if (*p >= 'A' && *p <= 'F')
            digit = (uint64_t)(*p - 'A' + 10);
        else
            break;
        if (digits >= 16 ||
            v > (0xffffffffffffffffULL - digit) / 16ULL)
            return -1;
        v = (v << 4) | digit;
        p++;
        digits++;
    }
    if (!digits || (*p && *p != ' '))
        return -1;
    *out = v;
    return 0;
}
static int ksh_parse_hex_strict(const char **sp, uint64_t *out)
{
    const char *p;
    uint64_t v = 0;
    int digits = 0;
    if (!sp || !*sp || !out)
        return -1;
    p = *sp;
    while (*p == ' ') p++;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        p += 2;
    for (;;) {
        uint64_t digit;
        if (digits >= 16)
            return -1;
        if (*p >= '0' && *p <= '9')
            digit = (uint64_t)(*p - '0');
        else if (*p >= 'a' && *p <= 'f')
            digit = (uint64_t)(*p - 'a' + 10);
        else if (*p >= 'A' && *p <= 'F')
            digit = (uint64_t)(*p - 'A' + 10);
        else
            break;
        if (v > (0xffffffffffffffffULL - digit) / 16ULL)
            return -1;
        v = (v << 4) | digit;
        p++;
        digits++;
    }
    if (!digits || (*p && *p != ' '))
        return -1;
    *out = v;
    *sp = p;
    return 0;
}
static int ksh_args_end(const char *p)
{
    if (!p)
        return 0;
    while (*p == ' ') p++;
    return !*p;
}
static int ksh_command_token(const char *args, const char *token)
{
    int n = 0;
    if (!args || !token)
        return 0;
    while (token[n] && args[n] && token[n] == args[n])
        n++;
    if (token[n])
        return 0;
    return !args[n] || args[n] == ' ';
}

static int ksh_page_arg_ok(uint64_t page)
{
    return page && !(page & 0xFFFULL) &&
           page <= (uint64_t)(~(unsigned long)0) - 0x1000ULL;
}
static void ksh_utoa_hex(uint64_t v, char *buf)
{
    static const char *h = "0123456789abcdef";
    char tmp[32];
    int i = 0, j = 0;
    if (v == 0) tmp[i++] = '0';
    while (v > 0) { tmp[i++] = h[v & 0xF]; v >>= 4; }
    buf[j++] = '0';
    buf[j++] = 'x';
    while (i > 0) buf[j++] = tmp[--i];
    buf[j] = '\0';
}
static int ksh_is_err(const void *p)
{
    return (unsigned long)p >= (unsigned long)-4095L;
}

/* ---- kallsyms-resolved kernel API (functions only: kallsyms here is
 * code-only, data symbols never resolve) ---- */
enum ksh_pid_type { KSH_PIDTYPE_PID, KSH_PIDTYPE_TGID };
struct ksh_pid_ns;
static pid_t (*p_task_pid_nr_ns)(void *task, int type, void *ns) = 0;
static void *(*p_find_get_task_by_vpid)(int nr) = 0;
#ifndef KSH_LAB_TASK_LOOKUP
extern int kp_task_compat_init(long (*probe_read)(void *dst, const void *src,
                                                   unsigned long size));
extern void kp_put_task_struct(void *task);
#endif
static void (*p_put_task_struct)(void *task) = 0;
#ifdef KSH_LAB_TASK_LOOKUP
static void *(*p_find_task_by_vpid)(int nr) = 0;
static void ksh_lab_put_task_noop(void *task)
{
    (void)task;
}
static void *ksh_lab_find_get_task_by_vpid(int nr)
{
    if (!p_find_task_by_vpid)
        return 0;
    return p_find_task_by_vpid(nr);
}
#endif
static void *(*p_get_task_mm)(void *task) = 0;
static void (*p_mmput)(void *mm) = 0;
static int (*p_access_remote_vm)(void *mm, unsigned long addr, void *buf,
                                 int len, unsigned int gup_flags) = 0;
static long (*p_probe_kernel_read)(void *dst, const void *src,
                                   unsigned long size) = 0;
static int (*p_apply_to_page_range)(void *mm, unsigned long addr,
                                    unsigned long size,
                                    int (*fn)(void *pte, unsigned long token,
                                              unsigned long addr, void *data),
                                    void *data) = 0;
static void *p_do_mem_abort_addr = 0;
/* use_mm worker set (kthread-only on pre-5.8, same constraint as kfrida's
 * XOL worker: calling use_mm on a user task corrupts current->mm). */
static void *(*p_kthread_create_on_node)(int (*fn)(void *data), void *data,
                                         int node, const char *name, ...) = 0;
static int (*p_wake_up_process)(void *task) = 0;
static int (*p_kthread_stop)(void *task) = 0;
static void (*p_use_mm_k)(void *mm) = 0;
static void (*p_unuse_mm_k)(void *mm) = 0;
static void (*p_schedule)(void) = 0;
static unsigned long (*p_vm_mmap)(void *file, unsigned long addr,
                                   unsigned long len, unsigned long prot,
                                   unsigned long flag,
                                   unsigned long offset) = 0;
static void (*p_flush_icache_range)(unsigned long start,
                                    unsigned long end) = 0;
#define KSH_FOLL_WRITE 0x01u
#define KSH_FOLL_TOUCH 0x02u
#define KSH_FOLL_FORCE 0x10u
#define KSH_PROT_RW 0x3u
#define KSH_MAP_ANON 0x20u
#define KSH_MAP_PRIVATE 0x02u
#define KSH_MAP_LOCKED 0x2000u
#define KSH_MAP_FIXED_NOREPLACE 0x100000u

static inline pid_t ksh_current_tgid(void)
{
    if (p_task_pid_nr_ns)
        return p_task_pid_nr_ns(current, KSH_PIDTYPE_TGID, 0);
    return 0;
}

/* ---- PTE helpers (ARM64 PTE layout is architectural, 4.19-safe) ---- */
#define KSH_PTE_VALID  (1UL << 0)
#define KSH_PTE_AF (1UL << 10)
#define KSH_PTE_UXN    (1UL << 54)
#define KSH_PTE_PFN_MASK 0x0000FFFFFFFFF000UL
#define KSH_PTE_PRESERVE_MASK (KSH_PTE_AF | (1UL << 51) | (1UL << 55))
#define KSH_PTE_TYPE_MASK (3UL << 0)
#define KSH_PTE_TYPE_PAGE (3UL << 0)
#define KSH_PTE_TABLE_BIT (1UL << 1)
#define KSH_PTE_CONT (1UL << 52)
#define KSH_PTE_SPECIAL (1UL << 56)
#define KSH_PTE_DEVMAP (1UL << 57)
#ifndef KSH_FAULT_PTE_VERIFY
#define KSH_FAULT_PTE_VERIFY 1
#endif

struct ksh_pte_op {
    int mode; /* 0=read, 1=write word */
    uint64_t *out_val;
    uint64_t write_val;
};
static int ksh_pte_op_cb(void *pte, unsigned long token, unsigned long addr,
                         void *data)
{
    struct ksh_pte_op *ctx = (struct ksh_pte_op *)data;
    uint64_t *p = (uint64_t *)pte;
    (void)token;
    (void)addr;
    if (ctx->out_val)
        *ctx->out_val = *p;
    if (ctx->mode == 1)
        *p = ctx->write_val;
    return 0;
}
struct ksh_pte_replace {
    uint64_t expected;
    uint64_t desired;
    int matched;
};
static int ksh_pte_replace_cb(void *pte, unsigned long token,
                              unsigned long addr, void *data)
{
    struct ksh_pte_replace *ctx = (struct ksh_pte_replace *)data;
    uint64_t *p = (uint64_t *)pte;
    (void)token;
    (void)addr;
    if ((*p & ~KSH_PTE_PRESERVE_MASK) !=
        (ctx->expected & ~KSH_PTE_PRESERVE_MASK))
        return 1;
    *p = (ctx->desired & ~KSH_PTE_PRESERVE_MASK) |
         (*p & KSH_PTE_PRESERVE_MASK);
    ctx->matched = 1;
    return 0;
}
static int ksh_pte_replace_if(void *mm, unsigned long va,
                              uint64_t expected, uint64_t desired)
{
    struct ksh_pte_replace ctx;
    int rc;
    if (!p_apply_to_page_range)
        return -1;
    ctx.expected = expected;
    ctx.desired = desired;
    ctx.matched = 0;
    rc = p_apply_to_page_range(mm, va & ~0xFFFUL, 0x1000,
                               ksh_pte_replace_cb, &ctx);
    if (rc)
        return -1;
    return ctx.matched ? 0 : -2;
}

static uint64_t ksh_pte_read(void *mm, unsigned long va)
{
    struct ksh_pte_op op;
    uint64_t v = 0;
    if (!p_apply_to_page_range)
        return 0;
    op.mode = 0;
    op.out_val = &v;
    op.write_val = 0;
    if (p_apply_to_page_range(mm, va & ~0xFFFUL, 0x1000, ksh_pte_op_cb, &op))
        return 0;
    return v;
}
static int ksh_pte_identity_match(uint64_t live, uint64_t expected)
{
    return (live & ~KSH_PTE_PRESERVE_MASK) ==
           (expected & ~KSH_PTE_PRESERVE_MASK);
}
static int ksh_pte_normal_leaf(uint64_t pte)
{
    return (pte & KSH_PTE_VALID) &&
           (pte & KSH_PTE_TYPE_MASK) == KSH_PTE_TYPE_PAGE &&
           (pte & KSH_PTE_TABLE_BIT) &&
           !(pte & (KSH_PTE_CONT | KSH_PTE_SPECIAL | KSH_PTE_DEVMAP)) &&
           (pte & KSH_PTE_PFN_MASK);
}
static inline void ksh_tlb_flush_all(void)
{
    __asm__ volatile("dsb ishst\n\t"
                     "tlbi vmalle1is\n\t"
                     "dsb ish\n\t"
                     "isb\n\t" ::: "memory");
}

#define KSH_MAX_Q_PAGES 32
struct ksh_q_page {
    int active;
    pid_t tgid;
    void *mm;
    unsigned long va;
    uint64_t pfn;
    uint64_t generation;
};
struct ksh_q_ref {
    int slot;
    uint64_t pfn;
    uint64_t generation;
};
static struct ksh_q_page g_q_pages[KSH_MAX_Q_PAGES];
static uint64_t g_q_generation;

static int ksh_q_registry_full(void)
{
    int i;
    for (i = 0; i < KSH_MAX_Q_PAGES; i++)
        if (!g_q_pages[i].active)
            return 0;
    return 1;
}

static int ksh_q_register(pid_t tgid, void *task, void *mm,
                          unsigned long page)
{
    unsigned char touch;
    unsigned char value;
    uint64_t pte, live;
    uint64_t generation;
    void *mm_ref = 0;
    int i, slot = -1, rc = -1;
    if (tgid <= 0 || !task || ksh_is_err(task) || !mm || ksh_is_err(mm) ||
        !ksh_page_arg_ok(page) || !p_get_task_mm || !p_mmput ||
        !p_access_remote_vm || !p_apply_to_page_range ||
        ksh_q_registry_full())
        return -1;
    for (i = 0; i < KSH_MAX_Q_PAGES; i++) {
        if (g_q_pages[i].active && g_q_pages[i].mm == mm &&
            g_q_pages[i].va == page)
            return -2;
        if (slot < 0 && !g_q_pages[i].active)
            slot = i;
    }
    if (slot < 0)
        return -1;
    mm_ref = p_get_task_mm(task);
    if (!mm_ref || ksh_is_err(mm_ref)) {
        rc = -5;
        goto fail;
    }
    if (mm_ref != mm) {
        rc = -5;
        goto fail;
    }
    if (p_access_remote_vm(mm, page, &touch, 1, KSH_FOLL_TOUCH) != 1) {
        rc = -3;
        goto fail;
    }
    value = touch;
    if (p_access_remote_vm(mm, page, &value, 1,
                           KSH_FOLL_WRITE | KSH_FOLL_TOUCH) != 1) {
        rc = -3;
        goto fail;
    }
    pte = ksh_pte_read(mm, page);
    live = ksh_pte_read(mm, page);
    if (!ksh_pte_normal_leaf(pte) || !ksh_pte_normal_leaf(live) ||
        !ksh_pte_identity_match(live, pte)) {
        rc = -4;
        goto fail;
    }
    generation = __atomic_add_fetch(&g_q_generation, 1, __ATOMIC_RELAXED);
    if (!generation)
        generation = __atomic_add_fetch(&g_q_generation, 1, __ATOMIC_RELAXED);
    g_q_pages[slot].tgid = tgid;
    g_q_pages[slot].mm = mm_ref;
    g_q_pages[slot].va = page;
    g_q_pages[slot].pfn = pte & KSH_PTE_PFN_MASK;
    g_q_pages[slot].generation = generation;
    __atomic_store_n(&g_q_pages[slot].active, 1, __ATOMIC_RELEASE);
    mm_ref = 0;
    return 0;
fail:
    if (mm_ref && !ksh_is_err(mm_ref))
        p_mmput(mm_ref);
    return rc;
}

static int ksh_q_get(void *mm, unsigned long page, struct ksh_q_ref *ref,
                     uint64_t *pte_out)
{
    int i;
    struct ksh_q_page *q;
    uint64_t pte;
    if (!mm || ksh_is_err(mm) || !ref || !ksh_page_arg_ok(page))
        return -1;
    for (i = 0; i < KSH_MAX_Q_PAGES; i++) {
        q = &g_q_pages[i];
        if (q->active && q->mm == mm && q->va == page)
            break;
    }
    if (i == KSH_MAX_Q_PAGES)
        return -2;
    if (!g_q_pages[i].mm || ksh_is_err(g_q_pages[i].mm))
        return -3;
    pte = ksh_pte_read(mm, page);
    if (!ksh_pte_normal_leaf(pte) ||
        (pte & KSH_PTE_PFN_MASK) != g_q_pages[i].pfn)
        return -3;
    ref->slot = i;
    ref->pfn = g_q_pages[i].pfn;
    ref->generation = g_q_pages[i].generation;
    if (pte_out)
        *pte_out = pte;
    return 0;
}

static int ksh_q_validate(void *mm, unsigned long page,
                          const struct ksh_q_ref *ref, uint64_t *pte_out)
{
    const struct ksh_q_page *q;
    uint64_t pte;
    if (!mm || ksh_is_err(mm) || !ref || ref->slot < 0 ||
        ref->slot >= KSH_MAX_Q_PAGES)
        return -1;
    q = &g_q_pages[ref->slot];
    if (!q->active || !q->mm || ksh_is_err(q->mm) || q->mm != mm ||
        q->va != page || q->pfn != ref->pfn ||
        q->generation != ref->generation)
        return -2;
    pte = ksh_pte_read(mm, page);
    if (!ksh_pte_normal_leaf(pte) ||
        (pte & KSH_PTE_PFN_MASK) != ref->pfn)
        return -2;
    if (pte_out)
        *pte_out = pte;
    return 0;
}

static int ksh_q_remove(void *mm, unsigned long page, uint64_t generation)
{
    int i;
    for (i = 0; i < KSH_MAX_Q_PAGES; i++) {
        struct ksh_q_page *q = &g_q_pages[i];
        void *mm_ref;
        if (!q->active || q->mm != mm || q->va != page ||
            q->generation != generation)
            continue;
        mm_ref = q->mm;
        q->active = 0;
        q->tgid = 0;
        q->mm = 0;
        q->va = 0;
        q->pfn = 0;
        q->generation = 0;
        if (mm_ref && !ksh_is_err(mm_ref))
            p_mmput(mm_ref);
        return 1;
    }
    return 0;
}

static void ksh_q_remove_all(void)
{
    int i;
    for (i = 0; i < KSH_MAX_Q_PAGES; i++) {
        struct ksh_q_page *q = &g_q_pages[i];
        void *mm_ref;
        if (!q->active)
            continue;
        mm_ref = q->mm;
        q->active = 0;
        q->tgid = 0;
        q->mm = 0;
        q->va = 0;
        q->pfn = 0;
        q->generation = 0;
        if (mm_ref && !ksh_is_err(mm_ref))
            p_mmput(mm_ref);
    }
}

static const char *ksh_map_lock_state(int locked)
{
    return locked ? "locked (MAP_LOCKED)" : "MAP_LOCKED required";
}

/* ---- shadow slots ---- */
#define KSH_MAX_SLOTS 8
struct ksh_slot {
    int active;
    int cleanup_failed;
    pid_t tgid;
    void *mm;
    uint64_t target_page;
    uint64_t target_orig_pte;
    uint64_t alias_va;
    uint64_t alias_orig_pte;
    uint64_t alias_generation;
    uint64_t exec_base;
    uint64_t hits;
    uint64_t pass3_refused;
    unsigned int reap_misses;
};
static struct ksh_slot g_slots[KSH_MAX_SLOTS];
static pid_t g_dbg_tgid = 0; /* attach-equivalent: which tgid we serve */

static unsigned char g_copy_buf[0x1000];
static unsigned char g_tramp_buf2[0x1000];
static int g_copy_busy;
static int g_ctl_busy;
static int g_worker_reap_busy;
static int g_map_work_busy;
static int g_map_near_work_busy;
static int g_flush_work_busy;
#define KSH_FAULT_STATE_CLOSED 1U
#define KSH_FAULT_STATE_COUNT_INC 2U
#define KSH_FAULT_STATE_COUNT_MASK (~1U)
#define KSH_DRAIN_SPINS 4096UL
#define KSH_WORKER_DRAIN_SPINS 262144UL
static unsigned int g_fault_state;
#if KSH_FAULT_DIAG
static uint64_t g_fault_calls;
static uint64_t g_fault_far;
static uint64_t g_fault_esr;
static uint64_t g_fault_reject_ec;
static uint64_t g_fault_reject_ifsc;
static uint64_t g_fault_reject_regs;
static uint64_t g_fault_reject_mm;
static uint64_t g_fault_reject_slot;
static uint64_t g_fault_reject_verify;
static uint64_t g_fault_target_calls;
static uint64_t g_fault_target_far;
static uint64_t g_fault_target_esr;
#endif
static int g_shutdown = 0;

static void ksh_fault_state_close(void)
{
    __atomic_fetch_or(&g_fault_state, KSH_FAULT_STATE_CLOSED,
                      __ATOMIC_ACQ_REL);
}

static void ksh_fault_state_reopen(void)
{
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE))
        return;
    __atomic_fetch_and(&g_fault_state, ~KSH_FAULT_STATE_CLOSED,
                       __ATOMIC_ACQ_REL);
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE))
        ksh_fault_state_close();
}

static int ksh_fault_handlers_busy(void)
{
    return (__atomic_load_n(&g_fault_state, __ATOMIC_ACQUIRE) &
            KSH_FAULT_STATE_COUNT_MASK) != 0;
}

static int ksh_wait_fault_handlers(void)
{
    unsigned long spins = 0;
    while (ksh_fault_handlers_busy()) {
        if (spins++ >= KSH_DRAIN_SPINS)
            return -1;
        if (p_schedule)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    return 0;
}

static int ksh_runtime_busy(void)
{
    return ksh_fault_handlers_busy() ||
           __atomic_load_n(&g_ctl_busy, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&g_worker_reap_busy, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&g_copy_busy, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&g_map_work_busy, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&g_map_near_work_busy, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&g_flush_work_busy, __ATOMIC_ACQUIRE);
}

static int ksh_wait_runtime_quiescent(void)
{
    unsigned long spins = 0;
    while (ksh_runtime_busy()) {
        if (spins++ >= KSH_WORKER_DRAIN_SPINS)
            return -1;
        if (p_schedule)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    return 0;
}

static int ksh_runtime_workers_busy(void)
{
    return ksh_fault_handlers_busy() ||
           __atomic_load_n(&g_worker_reap_busy, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&g_copy_busy, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&g_map_work_busy, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&g_map_near_work_busy, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&g_flush_work_busy, __ATOMIC_ACQUIRE);
}

static int ksh_wait_runtime_workers(void)
{
    unsigned long spins = 0;
    while (ksh_runtime_workers_busy()) {
        if (spins++ >= KSH_WORKER_DRAIN_SPINS)
            return -1;
        if (p_schedule)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    return 0;
}

static int ksh_slot_overlap(void *mm, unsigned long va, uint64_t pte)
{
    int i;
    uint64_t pfn = pte & KSH_PTE_PFN_MASK;
    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        struct ksh_slot *s = &g_slots[i];
        if ((!s->active && !s->cleanup_failed) || s->mm != mm)
            continue;
        if (s->target_page == va || s->alias_va == va ||
            (s->target_orig_pte & KSH_PTE_PFN_MASK) == pfn ||
            (s->alias_orig_pte & KSH_PTE_PFN_MASK) == pfn)
            return 1;
    }
    return 0;
}

static void *ksh_current_mm(void)
{
    void *mm;
    if (!p_get_task_mm || !p_mmput)
        return 0;
    mm = p_get_task_mm(current);
    if (!mm || ksh_is_err(mm))
        return 0;
    return mm;
}

#define KSH_PT_REGS_PC_OFF 256UL
_Static_assert(__builtin_offsetof(struct pt_regs, pc) == KSH_PT_REGS_PC_OFF,
               "unexpected arm64 pt_regs layout");

/* ---- fault handler (do_mem_abort before-hook, argno 3) ---- */
static void ksh_after_abort(hook_fargs6_t *args, void *udata)
{
    (void)args;
    (void)udata;
}
static void ksh_before_abort_inner(hook_fargs6_t *args, void *udata)
{
    unsigned long far = (unsigned long)args->args[0];
    unsigned int esr = (unsigned int)args->args[1];
    struct pt_regs *regs = (struct pt_regs *)(uintptr_t)args->args[2];
    unsigned int ec, ifsc;
    unsigned long far_page;
    unsigned long *pc_ptr;
    pid_t tgid;
    void *cur_mm = 0;
    int i;
    (void)udata;
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE))
        return;

#if KSH_FAULT_DIAG
    __atomic_fetch_add(&g_fault_calls, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&g_fault_far, far, __ATOMIC_RELAXED);
    __atomic_store_n(&g_fault_esr, esr, __ATOMIC_RELAXED);
    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        if (__atomic_load_n(&g_slots[i].active, __ATOMIC_ACQUIRE) &&
            g_slots[i].target_page == (far & ~0xFFFUL)) {
            __atomic_fetch_add(&g_fault_target_calls, 1, __ATOMIC_RELAXED);
            __atomic_store_n(&g_fault_target_far, far, __ATOMIC_RELAXED);
            __atomic_store_n(&g_fault_target_esr, esr, __ATOMIC_RELAXED);
            break;
        }
    }
#endif
    ec = (esr >> 26) & 0x3FU;
    if (ec != 0x20) {
#if KSH_FAULT_DIAG
        __atomic_fetch_add(&g_fault_reject_ec, 1, __ATOMIC_RELAXED);
#endif
        return;
    }
    ifsc = esr & 0x3FU;
    if (ifsc < 0x0CU || ifsc > 0x0FU) {
#if KSH_FAULT_DIAG
        __atomic_fetch_add(&g_fault_reject_ifsc, 1, __ATOMIC_RELAXED);
#endif
        return;
    }
    /* F1: regs comes from hook args — validate readability BEFORE the
     * pc write. A stale/mismatched regs pointer here faults inside the
     * abort handler (nested el1_da panic). p_probe_kernel_read is
     * atomic-safe (fixup-based, no sleep). */
    if (!regs || !p_probe_kernel_read) {
#if KSH_FAULT_DIAG
        __atomic_fetch_add(&g_fault_reject_regs, 1, __ATOMIC_RELAXED);
#endif
        return;
    }
    {
        unsigned long pc;
        if (p_probe_kernel_read(&pc, (char *)regs + KSH_PT_REGS_PC_OFF,
                                sizeof(pc)) != 0) {
#if KSH_FAULT_DIAG
            __atomic_fetch_add(&g_fault_reject_regs, 1, __ATOMIC_RELAXED);
#endif
            return;
        }
    }

    tgid = ksh_current_tgid();
    far_page = far & ~0xFFFUL;
    cur_mm = ksh_current_mm();
    if (!cur_mm) {
#if KSH_FAULT_DIAG
        __atomic_fetch_add(&g_fault_reject_mm, 1, __ATOMIC_RELAXED);
#endif
        return;
    }
    pc_ptr = (unsigned long *)((char *)regs + KSH_PT_REGS_PC_OFF);

    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        struct ksh_slot *s = &g_slots[i];
        uint64_t off;
        if (!__atomic_load_n(&s->active, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&s->cleanup_failed, __ATOMIC_ACQUIRE) ||
            s->tgid != tgid || s->mm != cur_mm ||
            s->target_page != far_page)
            continue;
        off = far - far_page;
        if (off >= 0x1000)
            continue;
#if KSH_FAULT_PTE_VERIFY
        if (!ksh_pte_identity_match(
                ksh_pte_read(cur_mm, s->target_page),
                s->target_orig_pte | KSH_PTE_UXN) ||
            !ksh_pte_identity_match(
                ksh_pte_read(cur_mm, s->alias_va),
                s->alias_orig_pte & ~KSH_PTE_UXN)) {
#if KSH_FAULT_DIAG
            __atomic_fetch_add(&g_fault_reject_verify, 1,
                               __ATOMIC_RELAXED);
#endif
            continue;
        }
#endif
        *pc_ptr = (unsigned long)(s->exec_base + off);
        args->skip_origin = 1;
        __atomic_add_fetch(&s->hits, 1, __ATOMIC_RELAXED);
        p_mmput(cur_mm);
        return;
    }
#if KSH_FAULT_DIAG
    __atomic_fetch_add(&g_fault_reject_slot, 1, __ATOMIC_RELAXED);
#endif
    p_mmput(cur_mm);
}

static void ksh_before_abort(hook_fargs6_t *args, void *udata)
{
    unsigned int state;
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE))
        return;
    for (;;) {
        state = __atomic_load_n(&g_fault_state, __ATOMIC_ACQUIRE);
        if ((state & KSH_FAULT_STATE_COUNT_MASK) ==
            KSH_FAULT_STATE_COUNT_MASK)
            return;
        if (__atomic_compare_exchange_n(&g_fault_state, &state,
                                       state + KSH_FAULT_STATE_COUNT_INC,
                                       0, __ATOMIC_ACQ_REL,
                                       __ATOMIC_ACQUIRE))
            break;
    }
    state = __atomic_load_n(&g_fault_state, __ATOMIC_ACQUIRE);
    if (state & KSH_FAULT_STATE_CLOSED) {
        __atomic_sub_fetch(&g_fault_state, KSH_FAULT_STATE_COUNT_INC,
                           __ATOMIC_ACQ_REL);
        return;
    }
    ksh_before_abort_inner(args, udata);
    __atomic_sub_fetch(&g_fault_state, KSH_FAULT_STATE_COUNT_INC,
                       __ATOMIC_ACQ_REL);
}

/* ---- CTL ---- */
static void *ksh_dbg_hook = 0;
static int ksh_hook_installed = 0;

static struct kprobe g_ksh_abort_kp = { .symbol_name = "do_mem_abort" };
static int g_ksh_abort_kprobe = 0;
static int (*p_register_kprobe)(struct kprobe *p) = 0;
static void (*p_unregister_kprobe)(struct kprobe *p) = 0;

/* ---- kprobe-based userspace hook (no PTE modification) ---- */
static struct kprobe g_ksh_user_kp = { .addr = 0 };
static int g_ksh_user_kprobe = 0;
static int g_ksh_user_tgid = 0;
static unsigned long g_ksh_user_hits = 0;
static unsigned long g_ksh_user_last_args[8];

static int ksh_user_kprobe_pre(struct kprobe *p, struct pt_regs *regs)
{
    int i;
    if (!regs)
        return 0;
    if (g_ksh_user_tgid && p_task_pid_nr_ns) {
        int pid = p_task_pid_nr_ns(current, KSH_PIDTYPE_TGID, 0);
        if (pid != g_ksh_user_tgid)
            return 0;
    }
    g_ksh_user_hits++;
    for (i = 0; i < 8; i++)
        g_ksh_user_last_args[i] = regs->regs[i];
    if (g_ksh_user_hits == 1) {
        pr_info("[kfshade] kprobe hit pid=%d pc=0x%lx\n",
                p_task_pid_nr_ns ? p_task_pid_nr_ns(current, KSH_PIDTYPE_TGID, 0) : 0,
                regs->pc);
    }
    return 0;
}

static int ksh_abort_kprobe_pre(struct kprobe *p, struct pt_regs *regs)
{
    hook_fargs6_t fake_args;
    (void)p;
    if (!regs || !ksh_hook_installed)
        return 0;
    fake_args.args[0] = regs->regs[0];
    fake_args.args[1] = regs->regs[1];
    fake_args.args[2] = (uint64_t)regs;
    ksh_before_abort_inner(&fake_args, 0);
    return 0;
}

static int ksh_ensure_abort_hook(void)
{
    hook_err_t herr;
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE))
        return -1;
    if (ksh_hook_installed)
        return 0;
    if (!p_do_mem_abort_addr)
        return -1;
    herr = hook_wrap(p_do_mem_abort_addr, 3,
                     (void *)ksh_before_abort,
                     (void *)ksh_after_abort, 0);
    if (herr) {
        pr_info("[kfshade] abort hook_wrap(do_mem_abort) failed: %d, trying kprobe fallback\n",
                (int)herr);
        if (!g_ksh_abort_kprobe && p_register_kprobe && p_unregister_kprobe) {
            g_ksh_abort_kp.pre_handler = ksh_abort_kprobe_pre;
            int rc = p_register_kprobe(&g_ksh_abort_kp);
            if (rc == 0) {
                g_ksh_abort_kprobe = 1;
                ksh_hook_installed = 1;
                pr_info("[kfshade] kprobe fallback: hooked do_mem_abort\n");
                return 0;
            }
            pr_info("[kfshade] kprobe fallback failed: %d\n", rc);
        }
        return -1;
    }
    ksh_hook_installed = 1;
    pr_info("[kfshade] hooked do_mem_abort\n");
    return 0;
}

/* ---- in-target mmap worker (kthread + use_mm; CTL cannot mmap
 * directly since vm_mmap operates on current->mm) ---- */
struct ksh_map_work {
    void *mm;
    void *thread;
    unsigned long len;
    unsigned long addr; /* result */
    unsigned long hint; /* 0 = anywhere; else preferred VA (no FIXED) */
    int locked;
    int done;
    int deferred;
};
static struct ksh_map_work g_map_work;
static struct ksh_map_work g_map_near_work;
static int ksh_map_fn(void *data)
{
    struct ksh_map_work *w = (struct ksh_map_work *)data;
    unsigned long a = 0;
    void *mm;
    if (!w)
        return 0;
    mm = __atomic_load_n(&w->mm, __ATOMIC_ACQUIRE);
    w->locked = 0;
    if (mm && !ksh_is_err(mm) && p_use_mm_k && p_unuse_mm_k &&
        p_vm_mmap && p_mmput) {
        p_use_mm_k(mm);
        a = p_vm_mmap(0, w->hint, w->len, KSH_PROT_RW,
                      KSH_MAP_PRIVATE | KSH_MAP_ANON, 0);
        if (a && !ksh_is_err((const void *)a))
            w->locked = 1;
        else
            a = 0;
        p_unuse_mm_k(mm);
    }
    if (mm && !ksh_is_err(mm) && p_mmput)
        p_mmput(mm);
    __atomic_store_n(&w->addr, a, __ATOMIC_RELEASE);
    __atomic_store_n(&w->done, 1, __ATOMIC_RELEASE);
    return 0;
}
/* mmap one RW page in target; returns VA or 0. Holds task ref across. */
static unsigned long ksh_map_page(void *task, void *mm, int *locked)
{
    void *th, *worker_mm;
    unsigned long spins = 0;
    int expected = 0;
    unsigned long a;
    if (locked)
        *locked = 0;
    if (!task || !mm || ksh_is_err(mm) || !p_get_task_mm || !p_mmput ||
        !p_kthread_create_on_node || !p_wake_up_process ||
        !p_kthread_stop || !p_schedule)
        return 0;
    if (!__atomic_compare_exchange_n(&g_map_work_busy, &expected, 1, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return 0;
    worker_mm = p_get_task_mm(task);
    if (!worker_mm || ksh_is_err(worker_mm) || worker_mm != mm) {
        if (worker_mm && !ksh_is_err(worker_mm) && p_mmput)
            p_mmput(worker_mm);
        __atomic_store_n(&g_map_work_busy, 0, __ATOMIC_RELEASE);
        return 0;
    }
    __atomic_store_n(&g_map_work.mm, worker_mm, __ATOMIC_RELEASE);
    g_map_work.len = 0x1000;
    g_map_work.addr = 0;
    g_map_work.hint = 0;
    g_map_work.locked = 0;
    __atomic_store_n(&g_map_work.thread, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_map_work.done, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_map_work.deferred, 0, __ATOMIC_RELEASE);
    th = p_kthread_create_on_node(ksh_map_fn, &g_map_work, -1,
                                  "kfshade_map");
    if (!th || ksh_is_err(th)) {
        p_mmput(worker_mm);
        __atomic_store_n(&g_map_work.mm, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_map_work.done, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_map_work.deferred, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_map_work_busy, 0, __ATOMIC_RELEASE);
        return 0;
    }
    __atomic_store_n(&g_map_work.thread, th, __ATOMIC_RELEASE);
    if (p_wake_up_process(th) < 0) {
        p_kthread_stop(th);
        if (worker_mm && !ksh_is_err(worker_mm) && p_mmput)
            p_mmput(worker_mm);
        __atomic_store_n(&g_map_work.mm, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_map_work.deferred, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g_map_work_busy, 0, __ATOMIC_RELEASE);
        return 0;
    }
    while (!__atomic_load_n(&g_map_work.done, __ATOMIC_ACQUIRE)) {
        if (spins >= KSH_WORKER_DRAIN_SPINS) {
            __atomic_store_n(&g_map_work.deferred, 1, __ATOMIC_RELEASE);
            return 0;
        }
        if ((spins++ & 0xFFUL) == 0)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    if (p_kthread_stop(th)) {
        __atomic_store_n(&g_map_work.deferred, 1, __ATOMIC_RELEASE);
        return 0;
    }
    a = __atomic_load_n(&g_map_work.addr, __ATOMIC_ACQUIRE);
    if (locked)
        *locked = __atomic_load_n(&g_map_work.locked, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_map_work.mm, 0, __ATOMIC_RELEASE);
    g_map_work.len = 0;
    g_map_work.addr = 0;
    g_map_work.hint = 0;
    g_map_work.locked = 0;
    __atomic_store_n(&g_map_work.thread, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_map_work.done, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_map_work.deferred, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_map_work_busy, 0, __ATOMIC_RELEASE);
    if (!a || ksh_is_err((void *)a))
        return 0;
    return a;
}

/* mmap one RW page in target near hint (for ±1MB ADR/literal pages:
 * a Q within 1MB of P makes the whole page fixable). */
static int ksh_map_near_fn(void *data)
{
    struct ksh_map_work *w = (struct ksh_map_work *)data;
    unsigned long a = 0;
    unsigned long max = ~(unsigned long)0;
    void *mm;
    int k;
    if (!w)
        return 0;
    mm = __atomic_load_n(&w->mm, __ATOMIC_ACQUIRE);
    w->locked = 0;
    if (mm && !ksh_is_err(mm) && p_use_mm_k && p_unuse_mm_k &&
        p_vm_mmap && p_mmput && ksh_page_arg_ok((uint64_t)w->hint)) {
        p_use_mm_k(mm);
        /* k=0: the exact hint (gap planting). k>=1: swipe outward.
         * FIXED_NOREPLACE gives exact placement or nothing per attempt.
         * ±2048 pages (±8MB): top-down mmap zones are densely packed up
         * close; the free frontier is usually a few MB out. */
        for (k = 0; k <= 2048; k++) {
            unsigned long delta = (unsigned long)k * 0x1000UL;
            unsigned long cand;
            if (w->hint <= max - delta) {
                cand = w->hint + delta;
                a = p_vm_mmap(0, cand, w->len, KSH_PROT_RW,
                              KSH_MAP_PRIVATE | KSH_MAP_ANON |
                              KSH_MAP_FIXED_NOREPLACE | KSH_MAP_LOCKED, 0);
                if (a && !ksh_is_err((const void *)a)) {
                    w->locked = 1;
                    break;
                }
                a = 0;
            }
            if (w->hint < delta)
                continue;
            cand = w->hint - delta;
            a = p_vm_mmap(0, cand, w->len, KSH_PROT_RW,
                          KSH_MAP_PRIVATE | KSH_MAP_ANON |
                          KSH_MAP_FIXED_NOREPLACE | KSH_MAP_LOCKED, 0);
            if (a && !ksh_is_err((const void *)a)) {
                w->locked = 1;
                break;
            }
            a = 0;
        }
        p_unuse_mm_k(mm);
    }
    if (mm && !ksh_is_err(mm) && p_mmput)
        p_mmput(mm);
    __atomic_store_n(&w->addr, a, __ATOMIC_RELEASE);
    __atomic_store_n(&w->done, 1, __ATOMIC_RELEASE);
    return 0;
}
static unsigned long ksh_map_page_near(void *task, void *mm,
                                       unsigned long hint, int *locked)
{
    void *th, *worker_mm;
    unsigned long spins = 0;
    int expected = 0;
    unsigned long a;
    if (locked)
        *locked = 0;
    if (!task || !mm || ksh_is_err(mm) || !ksh_page_arg_ok((uint64_t)hint) ||
        !p_get_task_mm || !p_mmput || !p_kthread_create_on_node ||
        !p_wake_up_process || !p_kthread_stop || !p_schedule)
        return 0;
    if (!__atomic_compare_exchange_n(&g_map_near_work_busy, &expected, 1, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return 0;
    worker_mm = p_get_task_mm(task);
    if (!worker_mm || ksh_is_err(worker_mm) || worker_mm != mm) {
        if (worker_mm && !ksh_is_err(worker_mm) && p_mmput)
            p_mmput(worker_mm);
        __atomic_store_n(&g_map_near_work_busy, 0, __ATOMIC_RELEASE);
        return 0;
    }
    __atomic_store_n(&g_map_near_work.mm, worker_mm, __ATOMIC_RELEASE);
    g_map_near_work.len = 0x1000;
    g_map_near_work.addr = 0;
    g_map_near_work.hint = hint & ~0xFFFUL;
    g_map_near_work.locked = 0;
    __atomic_store_n(&g_map_near_work.thread, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_map_near_work.done, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_map_near_work.deferred, 0, __ATOMIC_RELEASE);
    th = p_kthread_create_on_node(ksh_map_near_fn, &g_map_near_work, -1,
                                  "kfshade_map");
    if (!th || ksh_is_err(th)) {
        p_mmput(worker_mm);
        __atomic_store_n(&g_map_near_work.mm, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_map_near_work.done, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_map_near_work.deferred, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_map_near_work_busy, 0, __ATOMIC_RELEASE);
        return 0;
    }
    __atomic_store_n(&g_map_near_work.thread, th, __ATOMIC_RELEASE);
    if (p_wake_up_process(th) < 0) {
        p_kthread_stop(th);
        if (worker_mm && !ksh_is_err(worker_mm) && p_mmput)
            p_mmput(worker_mm);
        __atomic_store_n(&g_map_near_work.mm, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_map_near_work.deferred, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g_map_near_work_busy, 0, __ATOMIC_RELEASE);
        return 0;
    }
    while (!__atomic_load_n(&g_map_near_work.done, __ATOMIC_ACQUIRE)) {
        if (spins >= KSH_WORKER_DRAIN_SPINS) {
            __atomic_store_n(&g_map_near_work.deferred, 1, __ATOMIC_RELEASE);
            return 0;
        }
        if ((spins++ & 0xFFUL) == 0)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    if (p_kthread_stop(th)) {
        __atomic_store_n(&g_map_near_work.deferred, 1, __ATOMIC_RELEASE);
        return 0;
    }
    a = __atomic_load_n(&g_map_near_work.addr, __ATOMIC_ACQUIRE);
    if (locked)
        *locked = __atomic_load_n(&g_map_near_work.locked, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_map_near_work.mm, 0, __ATOMIC_RELEASE);
    g_map_near_work.len = 0;
    g_map_near_work.addr = 0;
    g_map_near_work.hint = 0;
    g_map_near_work.locked = 0;
    __atomic_store_n(&g_map_near_work.thread, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_map_near_work.done, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_map_near_work.deferred, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_map_near_work_busy, 0, __ATOMIC_RELEASE);
    if (!a || ksh_is_err((void *)a))
        return 0;
    return a;
}

static int ksh_fixup_branches(unsigned char *b1, unsigned long src_p,
                              unsigned long q1,
                              unsigned char *b2, unsigned long q2,
                              int *n_br, int *n_cc)
{
    uint32_t *w = (uint32_t *)b1;
    uint32_t *t = (uint32_t *)b2;
    int i, nslots = 0, nbr = 0, ncc = 0;
    for (i = 0; i < 1024; i++) {
        uint32_t ins = w[i];
        unsigned long pc = src_p + (unsigned long)i * 4; /* ORIGIN */
        unsigned long qpc = q1 + (unsigned long)i * 4; /* rewrite site */
        long off = 0;
        unsigned long tgt = 0;
        int is_bl = 0, cls = 0;
        if ((ins & 0xFC000000u) == 0x14000000u) { /* B */
            long imm = (long)(ins & 0x03FFFFFFu);
            if (imm & 0x02000000L)
                imm -= 0x04000000L;
            off = imm * 4;
            tgt = (unsigned long)((long)pc + off);
            cls = 1;
        } else if ((ins & 0xFC000000u) == 0x94000000u) { /* BL */
            long imm = (long)(ins & 0x03FFFFFFu);
            if (imm & 0x02000000L)
                imm -= 0x04000000L;
            off = imm * 4;
            tgt = (unsigned long)((long)pc + off);
            is_bl = 1;
            cls = 1;
        } else if ((ins & 0xFF000010u) == 0x54000000u) { /* B.cond */
            long imm = (long)((ins >> 5) & 0x7FFFFu);
            if (imm & 0x40000L)
                imm -= 0x80000L;
            tgt = (unsigned long)((long)pc + imm * 4);
            cls = 2;
        } else if ((ins & 0x7E000000u) == 0x34000000u) { /* CBZ/CBNZ */
            long imm = (long)((ins >> 5) & 0x7FFFFu);
            if (imm & 0x40000L)
                imm -= 0x80000L;
            tgt = (unsigned long)((long)pc + imm * 4);
            cls = 3;
        } else if ((ins & 0x7E000000u) == 0x36000000u) { /* TBZ/TBNZ */
            long imm = (long)((ins >> 5) & 0x3FFFu);
            if (imm & 0x2000L)
                imm -= 0x4000L;
            tgt = (unsigned long)((long)pc + imm * 4);
            cls = 4;
        } else {
            continue;
        }
        if (tgt >= src_p && tgt < src_p + 0x1000UL)
            continue; /* intra-page: safe as-is */
        if (nslots * 32 + 32 > 4096)
            return -2;
        if (cls == 1 && !is_bl) {
            /* B slot ends inside T: lr never touched. */
            unsigned long tpage = tgt & ~0xFFFUL;
            unsigned int lo12 = (unsigned int)(tgt & 0xFFFUL);
            unsigned long slot = q2 + (unsigned long)nslots * 32;
            long dp = ((long)tpage - (long)(slot & ~0xFFFUL)) >> 12;
            long nm = dp; /* T expressed from slot page; imm was 0-based */
            uint32_t nu;
            long so = (long)slot - (long)qpc; /* AArch64 B target = insn addr + off (no +4) */
            /* NOTE: adrp imm here is absolute-from-slot, not adjusted
             * from an original: nm = (Tpage - slotpage) pages. */
            if (so >= 0x8000000L || so < -0x8000000L)
                return -2;
            if (nm >= 0x100000L || nm < -0x100000L)
                return -2;
            nu = (uint32_t)(nm & 0x1FFFFFL);
            /* B hop preserves lr (b, never bl). */
            w[i] = 0x14000000u | ((((uint32_t)(so >> 2)) & 0x3FFFFFFu));
            t[nslots * 8 + 0] = 0x90000000u | ((nu & 3u) << 29) |
                                (((nu >> 2) & 0x7FFFFu) << 5) | 16u;
            t[nslots * 8 + 1] = 0x91000000u | ((uint32_t)lo12 << 10) |
                                (16u << 5) | 16u;
            t[nslots * 8 + 2] = 0xD61F0200u; /* br x16 */
            t[nslots * 8 + 3] = 0xD503201Fu; /* nop */
            t[nslots * 8 + 4] = 0xD503201Fu; /* nop */
            t[nslots * 8 + 5] = 0xD503201Fu; /* nop */
            t[nslots * 8 + 6] = 0xD503201Fu; /* nop */
            t[nslots * 8 + 7] = 0xD503201Fu; /* nop */
            nslots++;
            nbr++;
        } else if (cls == 1) {
            return -3;
        } else {
            /* 4B slot: b T. Retarget cond to slot (±1MB). Hop is `b`:
             * lr untouched, depth-safe. AArch64: target = insn addr + off. */
            unsigned long slot = q2 + (unsigned long)nslots * 32;
            long so = (long)slot - (long)qpc;
            long to = (long)tgt - (long)slot; /* slot-b sits at slot */
            uint32_t ccw;
            if (so >= 0x100000L || so < -0x100000L)
                return -2;
            if (to >= 0x8000000L || to < -0x8000000L)
                return -2;
            if (cls == 2) {
                uint32_t imm = ((uint32_t)(so >> 2)) & 0x7FFFFu;
                ccw = (ins & 0xFF00001Fu) | (imm << 5);
            } else if (cls == 3) {
                uint32_t imm = ((uint32_t)(so >> 2)) & 0x7FFFFu;
                ccw = (ins & 0xFF00001Fu) | (imm << 5);
            } else {
                uint32_t imm = ((uint32_t)(so >> 2)) & 0x3FFFu;
                ccw = (ins & 0xFFF0001Fu) | (imm << 5);
            }
            w[i] = ccw;
            t[nslots * 8 + 0] = 0x14000000u |
                                ((((uint32_t)(to >> 2)) & 0x3FFFFFFu));
            t[nslots * 8 + 1] = 0xD503201Fu; /* nop */
            t[nslots * 8 + 2] = 0xD503201Fu; /* nop */
            t[nslots * 8 + 3] = 0xD503201Fu; /* nop */
            t[nslots * 8 + 4] = 0xD503201Fu; /* nop */
            t[nslots * 8 + 5] = 0xD503201Fu; /* nop */
            t[nslots * 8 + 6] = 0xD503201Fu; /* nop */
            t[nslots * 8 + 7] = 0xD503201Fu; /* nop */
            nslots++;
            ncc++;
        }
    }
    *n_br = nbr;
    *n_cc = ncc;
    return 0;
}

static int ksh_cross_page_branch(const unsigned char *pg,
                                  unsigned long src_page, int *branch_off)
{
    const uint32_t *w = (const uint32_t *)pg;
    int i;
    for (i = 0; i < 1024; i++) {
        uint32_t ins = w[i];
        unsigned long pc = src_page + (unsigned long)i * 4;
        unsigned long tgt;
        long off;
        if ((ins & 0xFC000000u) == 0x14000000u ||
            (ins & 0xFC000000u) == 0x94000000u) {
            off = (long)(ins & 0x03FFFFFFu);
            if (off & 0x02000000L)
                off -= 0x04000000L;
            off *= 4;
        } else if ((ins & 0xFF000010u) == 0x54000000u ||
                   (ins & 0x7E000000u) == 0x34000000u) {
            off = (long)((ins >> 5) & 0x7FFFFu);
            if (off & 0x40000L)
                off -= 0x80000L;
            off *= 4;
        } else if ((ins & 0x7E000000u) == 0x36000000u) {
            off = (long)((ins >> 5) & 0x3FFFu);
            if (off & 0x2000L)
                off -= 0x4000L;
            off *= 4;
        } else {
            continue;
        }
        tgt = pc + (unsigned long)off;
        if (tgt < src_page || tgt >= src_page + 0x1000UL) {
            if (branch_off)
                *branch_off = i * 4;
            return 1;
        }
    }
    return 0;
}

/* Clear UXN on an aux page (trampolines, XOL-style scratch) WITHOUT
 * creating a redirect rule. One-way; the page stays executable until
 * unmapped. Needed because fresh anon RW pages fault on fetch. */
static int ksh_make_exec(void *mm, unsigned long page)
{
    struct ksh_q_ref q_ref;
    uint64_t pte, desired;
    if (!mm || !p_apply_to_page_range)
        return -1;
    page &= ~0xFFFUL;
    if (ksh_q_get(mm, page, &q_ref, &pte))
        return -2;
    desired = pte & ~KSH_PTE_UXN;
    if (ksh_pte_replace_if(mm, page, pte, desired))
        return -3;
    if (ksh_q_validate(mm, page, &q_ref, &pte) ||
        !ksh_pte_identity_match(pte, desired))
        return -4;
    ksh_tlb_flush_all();
    return 0;
}

/* ---- Pass-3: pc-relative fixup + refuse (killer-B fix).
 *
 * A Q copy executes at a different VA than P. Register-offset loads,
 * movz/movk, and INTRA-page branches are copy-safe. Three classes break:
 *  - ADRP (±4GB): REWRITABLE at any distance. new = old + (P-Q) pages.
 *  - ADR / LDR-literal (all widths) / PRFM-literal (±1MB): rewritable
 *    only when |Q-P| < 1MB (near-Q allocation); else REFUSE the copy.
 * Both pages are page-aligned so deltas are exact.
 * NOTE: linear sweep cannot tell code from literal pools; a data word
 * shaped like ADRP would be "fixed". The copy response reports the
 * fixup count so the operator can sanity-check; pages that then
 * misbehave should be dumped and inspected, not blindly armed. */
static int ksh_fixup_pcrel(unsigned char *pg, unsigned long src_page,
                           unsigned long dst_page, int *n_adrp, int *ref_off)
{
    long dpages = ((long)src_page - (long)dst_page) >> 12;
    long dbytes = (long)src_page - (long)dst_page;
    uint32_t *w = (uint32_t *)pg;
    int i, adrp = 0;
    for (i = 0; i < 1024; i++) {
        uint32_t ins = w[i];
        if ((ins & 0x9F000000u) == 0x90000000u) { /* ADRP */
            unsigned int rd = ins & 31u;
            long imm = (long)(((ins >> 5) & 0x7FFFFu) << 2 |
                              ((ins >> 29) & 3u));
            long nm;
            uint32_t nu;
            if (imm & 0x100000L)
                imm -= 0x200000L; /* sign-extend 21 */
            nm = imm + dpages;
            if (nm >= 0x100000L || nm < -0x100000L) {
                *ref_off = i * 4;
                return -2; /* ADRP out of ±4GB: refuse */
            }
            nu = (uint32_t)(nm & 0x1FFFFFL);
            w[i] = 0x90000000u | ((nu & 3u) << 29) |
                   (((nu >> 2) & 0x7FFFFu) << 5) | rd;
            adrp++;
        } else if ((ins & 0x9F000000u) == 0x10000000u || /* ADR */
                   (ins & 0xFF000000u) == 0x58000000u || /* LDR lit64 */
                   (ins & 0xFF000000u) == 0x18000000u || /* LDR lit32 */
                   (ins & 0xFF000000u) == 0x98000000u || /* LDRSW lit */
                   (ins & 0xFF000000u) == 0xD8000000u || /* PRFM lit */
                   (ins & 0xFF000000u) == 0x1C000000u || /* LDR lit S */
                   (ins & 0xFF000000u) == 0x5C000000u || /* LDR lit D */
                   (ins & 0xFF000000u) == 0x9C000000u) { /* LDR lit Q */
            /* ±1MB class: same target from Q needs off' = off + (P-Q).
             * In range only for near-Q; else refuse. */
            long off, noff;
            unsigned int rd = ins & 31u;
            if ((ins & 0x9F000000u) == 0x10000000u) { /* ADR: imm21 */
                off = (long)(((ins >> 5) & 0x7FFFFu) << 2 |
                             ((ins >> 29) & 3u));
                if (off & 0x100000L)
                    off -= 0x200000L;
                noff = off + dbytes;
                if (noff >= 0x100000L || noff < -0x100000L) {
                    *ref_off = i * 4;
                    return -1;
                }
                w[i] = 0x10000000u | (((uint32_t)(noff & 0x1FFFFFL) & 3u) << 29) |
                       ((((uint32_t)(noff & 0x1FFFFFL)) >> 2 & 0x7FFFFu) << 5) | rd;
            } else { /* literal loads: SXT(imm19)*4 */
                off = (long)((ins >> 5) & 0x7FFFFu);
                if (off & 0x40000L)
                    off -= 0x80000L;
                off *= 4;
                noff = off + dbytes;
                if (noff >= 0x100000L || noff < -0x100000L ||
                    (noff & 3L)) {
                    *ref_off = i * 4;
                    return -1;
                }
                w[i] = (ins & 0xFF000000u) |
                       ((((uint32_t)(noff >> 2)) & 0x7FFFFu) << 5) | rd;
            }
            adrp++; /* counts as a fixed pc-rel insn */
        }
    }
    *n_adrp = adrp;
    return 0;
}

/* Report-only sweep: count adrp / adr+literal without modifying.
 * Lets the operator pick shadowable pages (clean or adrp-only with
 * Q in range) before spending slots. */
static void ksh_scan_pcrel(unsigned char *pg, int *n_adrp, int *n_near)
{
    uint32_t *w = (uint32_t *)pg;
    int i, a = 0, n = 0;
    for (i = 0; i < 1024; i++) {
        uint32_t ins = w[i];
        if ((ins & 0x9F000000u) == 0x90000000u)
            a++;
        else if ((ins & 0x9F000000u) == 0x10000000u ||
                 (ins & 0xFF000000u) == 0x58000000u ||
                 (ins & 0xFF000000u) == 0x18000000u ||
                 (ins & 0xFF000000u) == 0x98000000u ||
                 (ins & 0xFF000000u) == 0xD8000000u ||
                 (ins & 0xFF000000u) == 0x1C000000u ||
                 (ins & 0xFF000000u) == 0x5C000000u ||
                 (ins & 0xFF000000u) == 0x9C000000u)
            n++;
    }
    *n_adrp = a;
    *n_near = n;
}

/* I-cache flush borrowed on the target mm (flush_icache_range is
 * VA-keyed to current->mm; CTL context borrows via use_mm worker,
 * same pattern as ksh_map_fn). access_remote_vm alone leaves stale
 * I-lines (proven by the XOL engine: kfrida.c kf_xol_fn). */
struct ksh_flush_work {
    void *mm;
    void *thread;
    unsigned long s, e;
    int done;
    int deferred;
};
static struct ksh_flush_work g_flush_work;
static int ksh_flush_fn(void *data)
{
    struct ksh_flush_work *w = (struct ksh_flush_work *)data;
    void *mm;
    if (!w)
        return 0;
    mm = __atomic_load_n(&w->mm, __ATOMIC_ACQUIRE);
    if (mm && !ksh_is_err(mm) && p_use_mm_k && p_unuse_mm_k &&
        p_flush_icache_range && p_mmput) {
        p_use_mm_k(mm);
        p_flush_icache_range(w->s, w->e);
        p_unuse_mm_k(mm);
    }
    if (mm && !ksh_is_err(mm) && p_mmput)
        p_mmput(mm);
    __atomic_store_n(&w->done, 1, __ATOMIC_RELEASE);
    return 0;
}
/* Flush [s,e) I-cache on mm. mm must be held by the caller across
 * the synchronous worker. Returns 0 on flushed, -1 otherwise. */
static int ksh_flush_icache(void *task, void *mm, unsigned long s,
                            unsigned long e)
{
    void *th, *worker_mm;
    unsigned long spins = 0;
    int expected = 0;
    if (!task || !mm || ksh_is_err(mm) || !p_get_task_mm || !p_mmput ||
        !p_kthread_create_on_node || !p_wake_up_process ||
        !p_kthread_stop || !p_schedule || !p_flush_icache_range)
        return -1;
    if (!__atomic_compare_exchange_n(&g_flush_work_busy, &expected, 1, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return -1;
    worker_mm = p_get_task_mm(task);
    if (!worker_mm || ksh_is_err(worker_mm) || worker_mm != mm) {
        if (worker_mm && !ksh_is_err(worker_mm) && p_mmput)
            p_mmput(worker_mm);
        __atomic_store_n(&g_flush_work_busy, 0, __ATOMIC_RELEASE);
        return -1;
    }
    __atomic_store_n(&g_flush_work.mm, worker_mm, __ATOMIC_RELEASE);
    g_flush_work.s = s;
    g_flush_work.e = e;
    __atomic_store_n(&g_flush_work.thread, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_flush_work.done, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_flush_work.deferred, 0, __ATOMIC_RELEASE);
    th = p_kthread_create_on_node(ksh_flush_fn, &g_flush_work, -1,
                                  "kfshade_flush");
    if (!th || ksh_is_err(th)) {
        p_mmput(worker_mm);
        __atomic_store_n(&g_flush_work.mm, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_flush_work.done, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_flush_work.deferred, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_flush_work_busy, 0, __ATOMIC_RELEASE);
        return -1;
    }
    __atomic_store_n(&g_flush_work.thread, th, __ATOMIC_RELEASE);
    if (p_wake_up_process(th) < 0) {
        p_kthread_stop(th);
        if (worker_mm && !ksh_is_err(worker_mm) && p_mmput)
            p_mmput(worker_mm);
        __atomic_store_n(&g_flush_work.mm, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_flush_work.deferred, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g_flush_work_busy, 0, __ATOMIC_RELEASE);
        return -1;
    }
    while (!__atomic_load_n(&g_flush_work.done, __ATOMIC_ACQUIRE)) {
        if (spins >= KSH_WORKER_DRAIN_SPINS) {
            __atomic_store_n(&g_flush_work.deferred, 1, __ATOMIC_RELEASE);
            return -1;
        }
        if ((spins++ & 0xFFUL) == 0)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    if (p_kthread_stop(th)) {
        __atomic_store_n(&g_flush_work.deferred, 1, __ATOMIC_RELEASE);
        return -1;
    }
    __atomic_store_n(&g_flush_work.mm, 0, __ATOMIC_RELEASE);
    g_flush_work.s = 0;
    g_flush_work.e = 0;
    __atomic_store_n(&g_flush_work.thread, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_flush_work.done, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_flush_work.deferred, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_flush_work_busy, 0, __ATOMIC_RELEASE);
    return 0;
}

static int ksh_reap_worker(void **mm, void **thread, int *done,
                           int *deferred, int *busy)
{
    void *th;
    if (!mm || !thread || !done || !deferred || !busy)
        return -1;
    if (!__atomic_load_n(busy, __ATOMIC_ACQUIRE)) {
        if (__atomic_load_n(deferred, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(done, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(thread, __ATOMIC_ACQUIRE))
            return -1;
        return 0;
    }
    if (!__atomic_load_n(deferred, __ATOMIC_ACQUIRE))
        return 0;
    if (!__atomic_load_n(done, __ATOMIC_ACQUIRE))
        return -1;
    th = __atomic_load_n(thread, __ATOMIC_ACQUIRE);
    if (!th || ksh_is_err(th) || !p_kthread_stop || p_kthread_stop(th))
        return -1;
    __atomic_store_n(mm, 0, __ATOMIC_RELEASE);
    __atomic_store_n(thread, 0, __ATOMIC_RELEASE);
    __atomic_store_n(done, 0, __ATOMIC_RELEASE);
    __atomic_store_n(deferred, 0, __ATOMIC_RELEASE);
    __atomic_store_n(busy, 0, __ATOMIC_RELEASE);
    return 0;
}

static int ksh_reap_workers(void)
{
    int expected = 0;
    int rc = 0;
    if (!__atomic_compare_exchange_n(&g_worker_reap_busy, &expected, 1, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return -1;
    if (ksh_reap_worker(&g_map_work.mm, &g_map_work.thread,
                        &g_map_work.done, &g_map_work.deferred,
                        &g_map_work_busy))
        rc = -1;
    if (ksh_reap_worker(&g_map_near_work.mm, &g_map_near_work.thread,
                        &g_map_near_work.done, &g_map_near_work.deferred,
                        &g_map_near_work_busy))
        rc = -1;
    if (ksh_reap_worker(&g_flush_work.mm, &g_flush_work.thread,
                        &g_flush_work.done, &g_flush_work.deferred,
                        &g_flush_work_busy))
        rc = -1;
    __atomic_store_n(&g_worker_reap_busy, 0, __ATOMIC_RELEASE);
    return rc;
}

static void ksh_legacy_cleanup_failed(struct ksh_slot *s)
{
    __atomic_store_n(&s->active, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->cleanup_failed, 1, __ATOMIC_RELEASE);
}

static void ksh_clear_slot(struct ksh_slot *s)
{
    void *mm = s->mm;
    unsigned long q_page = s->alias_va;
    uint64_t q_generation = s->alias_generation;
    if (mm && q_generation)
        ksh_q_remove(mm, q_page, q_generation);
    __atomic_store_n(&s->active, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->cleanup_failed, 0, __ATOMIC_RELEASE);
    s->tgid = 0;
    s->mm = 0;
    s->target_page = 0;
    s->target_orig_pte = 0;
    s->alias_va = 0;
    s->alias_orig_pte = 0;
    s->alias_generation = 0;
    s->exec_base = 0;
    s->hits = 0;
    s->pass3_refused = 0;
    s->reap_misses = 0;
    if (mm && !ksh_is_err(mm) && p_mmput)
        p_mmput(mm);
}

static int ksh_restore_owned_pte(void *mm, unsigned long page,
                                 uint64_t saved, uint64_t changed)
{
    uint64_t live, desired;
    if (!mm || !p_apply_to_page_range)
        return -1;
    live = ksh_pte_read(mm, page);
    desired = (saved & ~KSH_PTE_PRESERVE_MASK) |
              (live & KSH_PTE_PRESERVE_MASK);
    if (ksh_pte_identity_match(live, saved)) {
        if (live == desired)
            return 0;
        if (ksh_pte_replace_if(mm, page, live, desired))
            return -1;
        return 0;
    }
    if (!ksh_pte_identity_match(live, changed))
        return -1;
    if (ksh_pte_replace_if(mm, page, live, desired))
        return -1;
    return 0;
}

static int ksh_arm(pid_t tgid, unsigned long target_page,
                   unsigned long q_page, char *resp, int rlen)
{
    void *task = 0, *mm = 0;
    uint64_t q_pte = 0, t_pte = 0, q_exec, t_gate;
    uint64_t live_q, live_t;
    unsigned char touch;
    int slot = -1, i, slot_recorded = 0;
    int rb_q, rb_t;
    struct ksh_q_ref q_ref;
    struct ksh_slot *s = 0;

    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE))
        return -1;
    if (tgid <= 0 || !ksh_page_arg_ok(target_page) ||
        !ksh_page_arg_ok(q_page) || target_page == q_page ||
        (target_page & 0xFFFUL) != (q_page & 0xFFFUL) ||
        !p_find_get_task_by_vpid || !p_get_task_mm ||
        !p_apply_to_page_range || !p_access_remote_vm || !p_mmput) {
        pr_info("[kfshade] arm: invalid params tgid=%d tp=0x%lx qp=0x%lx\n",
                (int)tgid, target_page, q_page);
        return -1;
    }
    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        if (!g_slots[i].active && !g_slots[i].cleanup_failed && slot < 0)
            slot = i;
    }
    if (slot < 0) {
        pr_info("[kfshade] arm: no free slots\n");
        return -1;
    }
    task = p_find_get_task_by_vpid((int)tgid);
    if (!task || ksh_is_err(task)) {
        pr_info("[kfshade] arm: no task for tgid=%d\n", (int)tgid);
        return -2;
    }
    mm = p_get_task_mm(task);
    if (!mm || ksh_is_err(mm)) {
        pr_info("[kfshade] arm: no mm for tgid=%d\n", (int)tgid);
        if (p_put_task_struct)
            p_put_task_struct(task);
        return -2;
    }
    pr_info("[kfshade] arm: tgid=%d mm=%p slot=%d, ensuring abort hook\n",
            (int)tgid, mm, slot);
    if (ksh_ensure_abort_hook()) {
        pr_info("[kfshade] arm: ensure_abort_hook failed\n");
        goto fail_pre;
    }
    pr_info("[kfshade] arm: abort hook ok, q_get mm=%p q_page=0x%lx\n",
            mm, q_page);
    if (ksh_q_get(mm, q_page, &q_ref, &q_pte)) {
        pr_info("[kfshade] arm: ksh_q_get failed mm=%p q_page=0x%lx\n",
                mm, q_page);
        goto fail_pre;
    }
    pr_info("[kfshade] arm: q_get ok, pte=0x%llx\n",
            (unsigned long long)q_pte);
    if (p_access_remote_vm(mm, q_page, &touch, 1, KSH_FOLL_TOUCH) != 1) {
        pr_info("[kfshade] arm: access_remote_vm touch failed\n");
        goto fail_pre;
    }
    if (ksh_q_validate(mm, q_page, &q_ref, &live_q) ||
        !ksh_pte_identity_match(live_q, q_pte)) {
        pr_info("[kfshade] arm: q_validate failed\n");
        goto fail_pre;
    }
    q_pte = live_q;
    t_pte = ksh_pte_read(mm, target_page);
    if (!ksh_pte_normal_leaf(t_pte)) {
        pr_info("[kfshade] arm: target PTE not normal leaf\n");
        goto fail_pre;
    }
    live_t = ksh_pte_read(mm, target_page);
    if (!ksh_pte_normal_leaf(live_t) ||
        !ksh_pte_identity_match(live_t, t_pte)) {
        pr_info("[kfshade] arm: target PTE unstable\n");
        goto fail_pre;
    }
    t_pte = live_t;
    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        struct ksh_slot *old = &g_slots[i];
        if ((!old->active && !old->cleanup_failed) || old->mm != mm)
            continue;
        if (old->target_page == target_page || old->alias_va == q_page ||
            old->target_page == q_page || old->alias_va == target_page ||
            (old->target_orig_pte & KSH_PTE_PFN_MASK) ==
                (t_pte & KSH_PTE_PFN_MASK) ||
            (old->target_orig_pte & KSH_PTE_PFN_MASK) ==
                (q_pte & KSH_PTE_PFN_MASK) ||
            (old->alias_orig_pte & KSH_PTE_PFN_MASK) ==
                (t_pte & KSH_PTE_PFN_MASK) ||
            (old->alias_orig_pte & KSH_PTE_PFN_MASK) ==
                (q_pte & KSH_PTE_PFN_MASK)) {
            pr_info("[kfshade] arm: slot %d conflict (active=%d mm=%p)\n",
                    i, old->active, old->mm);
            goto fail_pre;
        }
    }
    if ((t_pte & KSH_PTE_PFN_MASK) == (q_pte & KSH_PTE_PFN_MASK)) {
        pr_info("[kfshade] arm: target and Q share PFN\n");
        goto fail_pre;
    }
    if (ksh_q_validate(mm, q_page, &q_ref, &live_q) ||
        !ksh_pte_identity_match(live_q, q_pte)) {
        pr_info("[kfshade] arm: q_validate failed (post-slot-check)\n");
        goto fail_pre;
    }
    q_pte = live_q;
    q_exec = q_pte & ~KSH_PTE_UXN;
    t_gate = t_pte | KSH_PTE_UXN;
    s = &g_slots[slot];
    __atomic_store_n(&s->active, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->cleanup_failed, 1, __ATOMIC_RELEASE);
    s->tgid = tgid;
    s->mm = mm;
    s->target_page = target_page;
    s->target_orig_pte = t_pte & ~KSH_PTE_AF;
    s->alias_va = q_page;
    s->alias_orig_pte = q_pte & ~KSH_PTE_AF;
    s->alias_generation = q_ref.generation;
    s->exec_base = q_page;
    s->hits = 0;
    s->pass3_refused = 0;
    s->reap_misses = 0;
    slot_recorded = 1;
    pr_info("[kfshade] arm: replacing PTEs q_exec=0x%llx t_gate=0x%llx\n",
            (unsigned long long)q_exec, (unsigned long long)t_gate);
    if (ksh_pte_replace_if(mm, q_page, q_pte, q_exec)) {
        pr_info("[kfshade] arm: PTE replace Q failed\n");
        goto rollback;
    }
    if (ksh_pte_replace_if(mm, target_page, t_pte, t_gate)) {
        pr_info("[kfshade] arm: PTE replace target failed\n");
        goto rollback;
    }
    ksh_tlb_flush_all();
    live_t = ksh_pte_read(mm, target_page);
    if (ksh_q_validate(mm, q_page, &q_ref, &live_q) ||
        !ksh_pte_identity_match(live_q, q_exec) ||
        !ksh_pte_identity_match(live_t, t_gate)) {
        pr_info("[kfshade] arm: post-replace validation failed\n");
        goto rollback;
    }
    __atomic_store_n(&s->cleanup_failed, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->active, 1, __ATOMIC_RELEASE);
    mm = 0;
    if (p_put_task_struct)
        p_put_task_struct(task);
    {
        char hbuf[32];
        ksh_utoa_hex(q_page, hbuf);
        ksh_strncpy(resp, "OK: shade armed exec=", rlen);
        ksh_strncat(resp, hbuf, rlen);
        ksh_strncat(resp, "\n", rlen);
    }
    pr_info("[kfshade] armed slot=%d tgid=%d page=0x%lx exec=0x%lx\n",
            slot, (int)tgid, target_page, q_page);
    return 0;
rollback:
    ksh_tlb_flush_all();
    rb_q = ksh_restore_owned_pte(mm, q_page, q_pte, q_exec);
    rb_t = ksh_restore_owned_pte(mm, target_page, t_pte, t_gate);
    ksh_tlb_flush_all();
    if (rb_q || rb_t ||
        ksh_q_validate(mm, q_page, &q_ref, &live_q) ||
        !ksh_pte_identity_match(live_q, q_pte) ||
        !ksh_pte_identity_match(ksh_pte_read(mm, target_page), t_pte)) {
        ksh_legacy_cleanup_failed(s);
        mm = 0;
        ksh_strncpy(resp,
                    "ERR: shade-arm rollback failed; recovery record retained\n",
                    rlen);
        pr_info("[kfshade] arm rollback failed; slot=%d retained\n", slot);
    } else {
        ksh_clear_slot(s);
        mm = 0;
        ksh_strncpy(resp, "ERR: shade-arm failed; PTE rollback completed\n",
                    rlen);
    }
    if (p_put_task_struct)
        p_put_task_struct(task);
    return -2;
fail_pre:
    if (slot_recorded) {
        ksh_clear_slot(s);
        mm = 0;
    }
    if (mm && !ksh_is_err(mm) && p_mmput)
        p_mmput(mm);
    if (task && !ksh_is_err(task) && p_put_task_struct)
        p_put_task_struct(task);
    return -2;
}

static int ksh_copy_page(pid_t tgid, unsigned long src_page,
                         unsigned long q_page, char *resp, int rlen)
{
    void *task = 0;
    void *mm = 0;
    uint64_t q_pte = 0, src_pte = 0, live_q, live_src;
    unsigned char touch;
    struct ksh_q_ref q_ref;
    int expected = 0;
    int r = -1;
    int w = -1;
    int fl = -1;
    int rc = -1;

    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE))
        return -1;
    if (tgid <= 0 || !ksh_page_arg_ok(src_page) ||
        !ksh_page_arg_ok(q_page) || src_page == q_page ||
        !p_find_get_task_by_vpid || !p_get_task_mm || !p_mmput ||
        !p_access_remote_vm || !p_apply_to_page_range)
        return -1;
    if (!__atomic_compare_exchange_n(&g_copy_busy, &expected, 1, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return -1;
    task = p_find_get_task_by_vpid((int)tgid);
    if (!task || ksh_is_err(task)) {
        rc = -2;
        goto out;
    }
    mm = p_get_task_mm(task);
    if (!mm || ksh_is_err(mm)) {
        rc = -2;
        goto out;
    }
    if (ksh_q_get(mm, q_page, &q_ref, &q_pte)) {
        ksh_strncpy(resp, "ERR: raw Q is not currently owned\n", rlen);
        rc = -3;
        goto out;
    }
    src_pte = ksh_pte_read(mm, src_page);
    if (!ksh_pte_normal_leaf(src_pte)) {
        ksh_strncpy(resp, "ERR: raw source page is not a normal leaf\n", rlen);
        rc = -3;
        goto out;
    }
    if ((src_pte & KSH_PTE_PFN_MASK) == (q_pte & KSH_PTE_PFN_MASK)) {
        ksh_strncpy(resp, "ERR: raw source and Q share a PFN\n", rlen);
        rc = -4;
        goto out;
    }
    if (ksh_slot_overlap(mm, q_page, q_pte)) {
        ksh_strncpy(resp, "ERR: raw Q is in use by a shade slot\n", rlen);
        rc = -4;
        goto out;
    }
    if (p_access_remote_vm(mm, q_page, &touch, 1, KSH_FOLL_TOUCH) != 1) {
        ksh_strncpy(resp, "ERR: raw Q touch failed\n", rlen);
        rc = -3;
        goto out;
    }
    if (ksh_q_validate(mm, q_page, &q_ref, &live_q) ||
        !ksh_pte_identity_match(live_q, q_pte)) {
        ksh_strncpy(resp, "ERR: raw Q mapping changed\n", rlen);
        rc = -6;
        goto out;
    }
    r = p_access_remote_vm(mm, src_page, g_copy_buf, 0x1000,
                           KSH_FOLL_TOUCH);
    if (r != 0x1000) {
        ksh_strncpy(resp, "ERR: raw source read failed\n", rlen);
        rc = -5;
        goto out;
    }
    live_src = ksh_pte_read(mm, src_page);
    if (!ksh_pte_normal_leaf(live_src) ||
        !ksh_pte_identity_match(live_src, src_pte)) {
        ksh_strncpy(resp, "ERR: raw source mapping changed\n", rlen);
        rc = -6;
        goto out;
    }
    if (ksh_q_validate(mm, q_page, &q_ref, &live_q) ||
        !ksh_pte_identity_match(live_q, q_pte)) {
        ksh_strncpy(resp, "ERR: raw Q mapping changed\n", rlen);
        rc = -6;
        goto out;
    }
    w = p_access_remote_vm(mm, q_page, g_copy_buf, 0x1000,
                           KSH_FOLL_WRITE | KSH_FOLL_TOUCH);
    if (w == 0x1000)
        fl = ksh_flush_icache(task, mm, q_page, q_page + 0x1000UL);
    if (w != 0x1000) {
        ksh_strncpy(resp, "ERR: raw Q write failed\n", rlen);
        rc = -7;
        goto out;
    }
    if (fl != 0) {
        ksh_strncpy(resp, "ERR: raw Q icache flush failed\n", rlen);
        rc = -8;
        goto out;
    }
    ksh_strncpy(resp, "OK: raw page copied\n", rlen);
    rc = 0;
out:
    if (mm && !ksh_is_err(mm) && p_mmput)
        p_mmput(mm);
    if (task && !ksh_is_err(task) && p_put_task_struct)
        p_put_task_struct(task);
    __atomic_store_n(&g_copy_busy, 0, __ATOMIC_RELEASE);
    return rc;
}

static int ksh_unarm(unsigned long target_page, char *resp, int rlen)
{
    int i;
    int result = -1;
    unsigned long page = target_page & ~0xFFFUL;
    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        struct ksh_slot *s = &g_slots[i];
        void *mm;
        uint64_t target_changed;
        uint64_t q_changed;
        uint64_t alias_live;
        int restore_target;
        int restore_q = 0;
        int target_ok;
        int q_ok;
        if ((!s->active && !s->cleanup_failed) ||
            s->target_page != page)
            continue;
        if (g_dbg_tgid > 0 && s->tgid != g_dbg_tgid)
            continue;
        ksh_fault_state_close();
        mm = s->mm;
        if (!mm || ksh_is_err(mm) || !p_apply_to_page_range || !p_mmput) {
            ksh_legacy_cleanup_failed(s);
            ksh_strncpy(resp, "ERR: shade cleanup has no mm\n", rlen);
            goto out;
        }
        ksh_legacy_cleanup_failed(s);
        if (ksh_wait_fault_handlers()) {
            ksh_strncpy(resp,
                        "ERR: shade cleanup fault drain failed; recovery record retained\n",
                        rlen);
            goto out;
        }
        alias_live = ksh_pte_read(mm, s->alias_va);
        target_changed = s->target_orig_pte | KSH_PTE_UXN;
        q_changed = s->alias_orig_pte & ~KSH_PTE_UXN;
        restore_target = ksh_restore_owned_pte(
            mm, s->target_page, s->target_orig_pte, target_changed);
        if (!(alias_live & KSH_PTE_VALID)) {
            q_ok = 1;
        } else if (ksh_pte_normal_leaf(alias_live) &&
                   (ksh_pte_identity_match(alias_live, s->alias_orig_pte) ||
                    ksh_pte_identity_match(alias_live, q_changed))) {
            restore_q = ksh_restore_owned_pte(
                mm, s->alias_va, s->alias_orig_pte, q_changed);
            q_ok = !restore_q &&
                   ksh_pte_identity_match(
                       ksh_pte_read(mm, s->alias_va),
                       s->alias_orig_pte);
        } else {
            q_ok = 1;
        }
        ksh_tlb_flush_all();
        target_ok = !restore_target &&
                    ksh_pte_identity_match(
                        ksh_pte_read(mm, s->target_page),
                        s->target_orig_pte);
        if (!target_ok || !q_ok) {
            ksh_legacy_cleanup_failed(s);
            ksh_strncpy(resp, "ERR: shade cleanup failed\n", rlen);
            goto out;
        }
        ksh_clear_slot(s);
        ksh_strncpy(resp, "OK: shade unarmed\n", rlen);
        pr_info("[kfshade] unarmed slot=%d\n", i);
        result = 0;
        goto out;
    }
    ksh_strncpy(resp, "ERR: no such shade\n", rlen);
    return -1;
out:
    ksh_fault_state_reopen();
    return result;
}

enum ksh_owner_state {
    KSH_OWNER_UNKNOWN,
    KSH_OWNER_ALIVE,
    KSH_OWNER_ABSENT,
    KSH_OWNER_REPLACED
};

static enum ksh_owner_state ksh_owner_lookup(pid_t tgid, void *recorded_mm)
{
    void *task = 0, *mm = 0;
    enum ksh_owner_state state = KSH_OWNER_UNKNOWN;
    if (tgid <= 0 || !recorded_mm || ksh_is_err(recorded_mm) ||
        !p_find_get_task_by_vpid || !p_get_task_mm || !p_mmput ||
        !p_put_task_struct)
        return KSH_OWNER_UNKNOWN;
    task = p_find_get_task_by_vpid((int)tgid);
    if (!task)
        return KSH_OWNER_ABSENT;
    if (ksh_is_err(task))
        return KSH_OWNER_UNKNOWN;
    mm = p_get_task_mm(task);
    if (mm && !ksh_is_err(mm)) {
        state = mm == recorded_mm ? KSH_OWNER_ALIVE : KSH_OWNER_REPLACED;
        p_mmput(mm);
    }
    p_put_task_struct(task);
    return state;
}

static int ksh_reap(char *resp, int rlen)
{
    int i, j, n = 0, qn = 0;
    int slot_failures = 0, q_failures = 0;
    int slot_unknown = 0, q_unknown = 0;
    char nbuf[32], qbuf[32], recovery[64];
    pid_t saved_tgid;
    if (ksh_reap_workers()) {
        ksh_strncpy(resp, "ERR: worker still live\n", rlen);
        return -1;
    }
    if (!p_find_get_task_by_vpid || !p_get_task_mm || !p_mmput ||
        !p_put_task_struct) {
        ksh_strncpy(resp, "ERR: reap unavailable\n", rlen);
        return -1;
    }
    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        struct ksh_slot *s = &g_slots[i];
        enum ksh_owner_state owner;
        pid_t slot_tgid;
        unsigned long target_page;
        int cleanup_failed;
        if (!__atomic_load_n(&s->active, __ATOMIC_ACQUIRE) &&
            !__atomic_load_n(&s->cleanup_failed, __ATOMIC_ACQUIRE))
            continue;
        cleanup_failed = __atomic_load_n(&s->cleanup_failed,
                                         __ATOMIC_ACQUIRE);
        owner = ksh_owner_lookup(s->tgid, s->mm);
        if (owner == KSH_OWNER_UNKNOWN) {
            slot_failures++;
            slot_unknown++;
            s->reap_misses++;
            pr_info("[kfshade] reap retained slot=%d tgid=%d owner=UNKNOWN\n",
                    i, (int)s->tgid);
            continue;
        }
        if (owner == KSH_OWNER_ALIVE && !cleanup_failed) {
            s->reap_misses = 0;
            continue;
        }
        if (owner != KSH_OWNER_ABSENT && owner != KSH_OWNER_REPLACED &&
            !(owner == KSH_OWNER_ALIVE && cleanup_failed)) {
            slot_failures++;
            slot_unknown++;
            s->reap_misses++;
            continue;
        }
        slot_tgid = s->tgid;
        target_page = s->target_page;
        saved_tgid = g_dbg_tgid;
        g_dbg_tgid = slot_tgid;
        if (!ksh_unarm(target_page, recovery, sizeof(recovery)) &&
            !__atomic_load_n(&s->active, __ATOMIC_ACQUIRE) &&
            !__atomic_load_n(&s->cleanup_failed, __ATOMIC_ACQUIRE)) {
            n++;
            qn++;
            pr_info("[kfshade] reaped slot=%d tgid=%d\n", i,
                    (int)slot_tgid);
        } else {
            slot_failures++;
            s->reap_misses++;
        }
        g_dbg_tgid = saved_tgid;
    }
    for (i = 0; i < KSH_MAX_Q_PAGES; i++) {
        struct ksh_q_page *q = &g_q_pages[i];
        enum ksh_owner_state owner;
        void *q_mm;
        pid_t tgid;
        unsigned long va;
        uint64_t generation;
        int referenced = 0;
        if (!q->active)
            continue;
        tgid = q->tgid;
        q_mm = q->mm;
        owner = ksh_owner_lookup(tgid, q_mm);
        if (owner == KSH_OWNER_UNKNOWN) {
            q_failures++;
            q_unknown++;
            pr_info("[kfshade] reap retained Q slot=%d tgid=%d owner=UNKNOWN\n",
                    i, (int)tgid);
            continue;
        }
        if (owner == KSH_OWNER_ALIVE)
            continue;
        if (owner != KSH_OWNER_ABSENT && owner != KSH_OWNER_REPLACED) {
            q_failures++;
            q_unknown++;
            continue;
        }
        for (j = 0; j < KSH_MAX_SLOTS; j++) {
            struct ksh_slot *s = &g_slots[j];
            if ((!__atomic_load_n(&s->active, __ATOMIC_ACQUIRE) &&
                 !__atomic_load_n(&s->cleanup_failed, __ATOMIC_ACQUIRE)) ||
                s->mm != q_mm || s->alias_va != q->va ||
                s->alias_generation != q->generation)
                continue;
            referenced = 1;
            break;
        }
        if (referenced) {
            q_failures++;
            continue;
        }
        va = q->va;
        generation = q->generation;
        if (!ksh_q_remove(q_mm, va, generation)) {
            q_failures++;
            continue;
        }
        qn++;
        pr_info("[kfshade] reaped Q slot=%d tgid=%d va=0x%lx\n", i,
                (int)tgid, va);
    }
    if (slot_failures || q_failures) {
        ksh_strncpy(resp, "ERR: reap incomplete: slot failures=", rlen);
        ksh_utoa_hex((uint64_t)slot_failures, nbuf);
        ksh_strncat(resp, nbuf, rlen);
        ksh_strncat(resp, ", Q failures=", rlen);
        ksh_utoa_hex((uint64_t)q_failures, qbuf);
        ksh_strncat(resp, qbuf, rlen);
        ksh_strncat(resp, ", slot owner unknown=", rlen);
        ksh_utoa_hex((uint64_t)slot_unknown, nbuf);
        ksh_strncat(resp, nbuf, rlen);
        ksh_strncat(resp, ", Q owner unknown=", rlen);
        ksh_utoa_hex((uint64_t)q_unknown, qbuf);
        ksh_strncat(resp, qbuf, rlen);
        ksh_strncat(resp, "\n", rlen);
        return -1;
    }
    ksh_strncpy(resp, "OK: reaped ", rlen);
    ksh_utoa_hex((uint64_t)n, nbuf);
    ksh_strncat(resp, nbuf, rlen);
    ksh_strncat(resp, " slots, ", rlen);
    ksh_utoa_hex((uint64_t)qn, qbuf);
    ksh_strncat(resp, qbuf, rlen);
    ksh_strncat(resp, " Q records\n", rlen);
    return 0;
}

static int ksh_copy_shadow_page(void *task, void *mm, pid_t tgid,
                                uint64_t dst, uint64_t src, char *resp,
                                int rlen)
{
    uint64_t src_pte = 0, dst_pte = 0, live_src = 0, live_dst = 0;
    struct ksh_q_ref dst_ref;
    int r = -1, w = -1, fx = -9, n_adrp = 0, ref_off = 0, fl = -1;
    int branch_off = 0;
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE)) {
        ksh_strncpy(resp, "ERR: module is shutting down\n", rlen);
        return -1;
    }
    if (!task || !mm || !p_access_remote_vm || !p_apply_to_page_range ||
        !p_flush_icache_range || !ksh_page_arg_ok(dst) ||
        !ksh_page_arg_ok(src) || dst == src) {
        ksh_strncpy(resp, "ERR: copy arguments unavailable\n", rlen);
        return -1;
    }
    if (ksh_q_get(mm, (unsigned long)dst, &dst_ref, &dst_pte)) {
        ksh_strncpy(resp, "ERR: copy destination is not currently owned\n",
                    rlen);
        return -1;
    }
    src_pte = ksh_pte_read(mm, (unsigned long)src);
    if (!ksh_pte_normal_leaf(src_pte)) {
        ksh_strncpy(resp, "ERR: copy source is not a normal leaf\n", rlen);
        return -1;
    }
    if ((src_pte & KSH_PTE_PFN_MASK) == (dst_pte & KSH_PTE_PFN_MASK) ||
        ksh_slot_overlap(mm, (unsigned long)dst, dst_pte)) {
        ksh_strncpy(resp, "ERR: copy destination conflicts with a shade\n", rlen);
        return -1;
    }
    r = p_access_remote_vm(mm, (unsigned long)src, g_copy_buf, 0x1000, 0);
    if (r != 0x1000) {
        ksh_strncpy(resp, "ERR: copy failed\n", rlen);
        return -1;
    }
    if (ksh_cross_page_branch(g_copy_buf, (unsigned long)src,
                              &branch_off)) {
        char obuf[32];
        ksh_strncpy(resp, "ERR: refuse cross-page branch at +", rlen);
        ksh_utoa_hex((uint64_t)branch_off, obuf);
        ksh_strncat(resp, obuf, rlen);
        ksh_strncat(resp, "\n", rlen);
        return -1;
    }
    fx = ksh_fixup_pcrel(g_copy_buf, (unsigned long)src,
                         (unsigned long)dst, &n_adrp, &ref_off);
    if (fx == -1) {
        char obuf[32];
        ksh_strncpy(resp, "ERR: refuse ADR/literal at +", rlen);
        ksh_utoa_hex((uint64_t)ref_off, obuf);
        ksh_strncat(resp, obuf, rlen);
        ksh_strncat(resp, " (Q too far)\n", rlen);
        return -1;
    }
    if (fx == -2) {
        char obuf[32];
        ksh_strncpy(resp, "ERR: refuse ADRP out of range at +", rlen);
        ksh_utoa_hex((uint64_t)ref_off, obuf);
        ksh_strncat(resp, obuf, rlen);
        ksh_strncat(resp, "\n", rlen);
        return -1;
    }
    if (fx != 0) {
        ksh_strncpy(resp, "ERR: copy failed\n", rlen);
        return -1;
    }
    live_src = ksh_pte_read(mm, (unsigned long)src);
    if (!ksh_pte_normal_leaf(live_src) ||
        !ksh_pte_identity_match(live_src, src_pte) ||
        ksh_q_validate(mm, (unsigned long)dst, &dst_ref, &live_dst) ||
        !ksh_pte_identity_match(live_dst, dst_pte)) {
        ksh_strncpy(resp, "ERR: copy mapping changed\n", rlen);
        return -1;
    }
    w = p_access_remote_vm(mm, (unsigned long)dst, g_copy_buf, 0x1000,
                           KSH_FOLL_WRITE | KSH_FOLL_TOUCH);
    if (w != 0x1000) {
        ksh_strncpy(resp, "ERR: copy failed\n", rlen);
        return -1;
    }
    fl = ksh_flush_icache(task, mm, (unsigned long)dst,
                          (unsigned long)dst + 0x1000);
    if (fl != 0) {
        ksh_strncpy(resp, "ERR: copy icache flush failed\n", rlen);
        return -1;
    }
    {
        char nbuf[32];
        ksh_strncpy(resp, "OK: page copied (fixup ", rlen);
        ksh_utoa_hex((uint64_t)n_adrp, nbuf);
        ksh_strncat(resp, nbuf, rlen);
        ksh_strncat(resp, " adrp, icache ok)\n", rlen);
    }
    pr_info("[kfshade] shade-copy tgid=%ld r=%d w=%d fixup=%d nadpr=%d refoff=0x%x flush=%d\n",
            (long)tgid, r, w, fx, n_adrp, ref_off, fl);
    return 0;
}

static int ksh_copy_shadow_tramp(void *task, void *mm, uint64_t dst,
                                 uint64_t src, uint64_t aux, char *resp,
                                 int rlen)
{
    uint64_t src_pte = 0, dst_pte = 0, aux_pte = 0;
    uint64_t live_src = 0, live_dst = 0, live_aux = 0;
    struct ksh_q_ref dst_ref, aux_ref;
    int r = -1, fx = -9, br = -9, n_adrp = 0, ref_off = 0;
    int nbr = 0, ncc = 0, w1 = -1, w2 = -1, fl1 = -99, fl2 = -99, i;
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE)) {
        ksh_strncpy(resp, "ERR: module is shutting down\n", rlen);
        return -1;
    }
    if (!task || !mm || !p_access_remote_vm || !p_apply_to_page_range ||
        !p_flush_icache_range || !ksh_page_arg_ok(dst) ||
        !ksh_page_arg_ok(src) || !ksh_page_arg_ok(aux) || dst == aux) {
        ksh_strncpy(resp, "ERR: tramp arguments unavailable\n", rlen);
        return -1;
    }
    if (ksh_q_get(mm, (unsigned long)dst, &dst_ref, &dst_pte) ||
        ksh_q_get(mm, (unsigned long)aux, &aux_ref, &aux_pte)) {
        ksh_strncpy(resp, "ERR: tramp destination is not currently owned\n",
                    rlen);
        return -1;
    }
    src_pte = ksh_pte_read(mm, (unsigned long)src);
    if (!ksh_pte_normal_leaf(src_pte)) {
        ksh_strncpy(resp, "ERR: tramp source is not a normal leaf\n", rlen);
        return -1;
    }
    if ((src_pte & KSH_PTE_PFN_MASK) == (dst_pte & KSH_PTE_PFN_MASK) ||
        (src_pte & KSH_PTE_PFN_MASK) == (aux_pte & KSH_PTE_PFN_MASK) ||
        (dst_pte & KSH_PTE_PFN_MASK) == (aux_pte & KSH_PTE_PFN_MASK) ||
        ksh_slot_overlap(mm, (unsigned long)dst, dst_pte) ||
        ksh_slot_overlap(mm, (unsigned long)aux, aux_pte)) {
        ksh_strncpy(resp, "ERR: tramp destination conflicts with a shade\n",
                    rlen);
        return -1;
    }
    r = p_access_remote_vm(mm, (unsigned long)src, g_copy_buf, 0x1000, 0);
    if (r != 0x1000) {
        ksh_strncpy(resp, "ERR: copy failed\n", rlen);
        return -1;
    }
    fx = ksh_fixup_pcrel(g_copy_buf, (unsigned long)src,
                         (unsigned long)dst, &n_adrp, &ref_off);
    if (fx == 0) {
        for (i = 0; i < 0x1000; i++)
            g_tramp_buf2[i] = 0;
        br = ksh_fixup_branches(g_copy_buf, (unsigned long)src,
                                (unsigned long)dst, g_tramp_buf2,
                                (unsigned long)aux, &nbr, &ncc);
    }
    if (fx == -1) {
        ksh_strncpy(resp, "ERR: refuse ADR/literal (Q too far)\n", rlen);
        return -1;
    }
    if (fx == -2) {
        ksh_strncpy(resp, "ERR: refuse ADRP out of range\n", rlen);
        return -1;
    }
    if (br == -3) {
        ksh_strncpy(resp, "ERR: unsupported far BL trampoline\n", rlen);
        return -1;
    }
    if (fx != 0 || br != 0) {
        ksh_strncpy(resp, "ERR: tramp no room/range\n", rlen);
        return -1;
    }
    live_src = ksh_pte_read(mm, (unsigned long)src);
    if (!ksh_pte_normal_leaf(live_src) ||
        !ksh_pte_identity_match(live_src, src_pte) ||
        ksh_q_validate(mm, (unsigned long)dst, &dst_ref, &live_dst) ||
        !ksh_pte_identity_match(live_dst, dst_pte) ||
        ksh_q_validate(mm, (unsigned long)aux, &aux_ref, &live_aux) ||
        !ksh_pte_identity_match(live_aux, aux_pte)) {
        ksh_strncpy(resp, "ERR: tramp mapping changed\n", rlen);
        return -1;
    }
    w1 = p_access_remote_vm(mm, (unsigned long)dst, g_copy_buf, 0x1000,
                            KSH_FOLL_WRITE | KSH_FOLL_TOUCH);
    if (w1 != 0x1000 ||
        ksh_q_validate(mm, (unsigned long)dst, &dst_ref, 0) ||
        ksh_q_validate(mm, (unsigned long)aux, &aux_ref, 0)) {
        ksh_strncpy(resp, "ERR: tramp write failed\n", rlen);
        return -1;
    }
    w2 = p_access_remote_vm(mm, (unsigned long)aux, g_tramp_buf2, 0x1000,
                            KSH_FOLL_WRITE | KSH_FOLL_TOUCH);
    if (w2 != 0x1000 ||
        ksh_q_validate(mm, (unsigned long)dst, &dst_ref, 0) ||
        ksh_q_validate(mm, (unsigned long)aux, &aux_ref, 0)) {
        ksh_strncpy(resp, "ERR: tramp write failed\n", rlen);
        return -1;
    }
    fl1 = ksh_flush_icache(task, mm, (unsigned long)dst,
                           (unsigned long)dst + 0x1000);
    fl2 = ksh_flush_icache(task, mm, (unsigned long)aux,
                           (unsigned long)aux + 0x1000);
    if (fl1 != 0 || fl2 != 0) {
        ksh_strncpy(resp, "ERR: tramp icache flush failed\n", rlen);
        return -1;
    }
    {
        char ab[32], bb[32], cb[32];
        ksh_strncpy(resp, "OK: tramp copied (", rlen);
        ksh_utoa_hex((uint64_t)n_adrp, ab);
        ksh_utoa_hex((uint64_t)nbr, bb);
        ksh_utoa_hex((uint64_t)ncc, cb);
        ksh_strncat(resp, ab, rlen);
        ksh_strncat(resp, " adrp, ", rlen);
        ksh_strncat(resp, bb, rlen);
        ksh_strncat(resp, " br, ", rlen);
        ksh_strncat(resp, cb, rlen);
        ksh_strncat(resp, " cc)\n", rlen);
    }
    pr_info("[kfshade] copy-tramp r=%d fx=%d br=%d adrp=%d nbr=%d ncc=%d w=%d/%d flush=%d/%d\n",
            r, fx, br, n_adrp, nbr, ncc, w1, w2, fl1, fl2);
    return 0;
}

static long kfshade_control0(const char *args, char *__user out_msg,
                             int outlen)
{
    char resp[512];
    int ctl_locked = 0;
    int ctl_expected = 0;
    int allow_shutdown;
    ksh_strncpy(resp, "", sizeof(resp));
    allow_shutdown = ksh_command_token(args, "shade-unarm") ||
                     ksh_command_token(args, "shade-reap");
    if (!args || !*args) {
        ksh_strncpy(resp, "ERR: empty command\n", sizeof(resp));
        goto send;
    }
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE) &&
        !allow_shutdown) {
        ksh_strncpy(resp, "ERR: module is shutting down\n", sizeof(resp));
        goto send;
    }
    if (!__atomic_compare_exchange_n(&g_ctl_busy, &ctl_expected, 1, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        ksh_strncpy(resp, "ERR: control busy\n", sizeof(resp));
        goto send;
    }
    ctl_locked = 1;
    if (__atomic_load_n(&g_shutdown, __ATOMIC_ACQUIRE) &&
        !allow_shutdown) {
        ksh_strncpy(resp, "ERR: module is shutting down\n", sizeof(resp));
        goto send;
    }
    if (ksh_reap_workers()) {
        ksh_strncpy(resp, "ERR: worker still live\n", sizeof(resp));
        goto send;
    }
    if (!ksh_strncmp(args, "shade-arm ", 10)) {
        /* shade-arm <tgid> <target_page_hex> <q_page_hex> */
        const char *p = args + 10;
        pid_t tgid;
        uint64_t tpage, qpage;
        if (ksh_parse_tgid_strict(&p, &tgid) ||
            ksh_parse_hex_strict(&p, &tpage) ||
            ksh_parse_hex_strict(&p, &qpage) || !ksh_args_end(p) ||
            !ksh_page_arg_ok(tpage) || !ksh_page_arg_ok(qpage) ||
            tpage == qpage) {
            ksh_strncpy(resp, "ERR: usage shade-arm <tgid> <target_page> <q_page>\n",
                        sizeof(resp));
        } else {
            if (!ksh_arm(tgid, (unsigned long)tpage, (unsigned long)qpage,
                         resp, sizeof(resp)))
                g_dbg_tgid = tgid;
            else if (!ksh_strlen(resp))
                ksh_strncpy(resp, "ERR: shade-arm failed (see dmesg)\n",
                            sizeof(resp));
        }
    } else if (!ksh_strncmp(args, "shade-unarm ", 12)) {
        const char *p = args + 12;
        uint64_t tpage;
        if (ksh_parse_hex_strict(&p, &tpage) || !ksh_args_end(p) ||
            !ksh_page_arg_ok(tpage))
            ksh_strncpy(resp, "ERR: usage shade-unarm <target_page>\n",
                        sizeof(resp));
        else
            ksh_unarm((unsigned long)tpage, resp, sizeof(resp));
    } else if (ksh_command_token(args, "shade-swap-arm") ||
               ksh_command_token(args, "shade-swap-unarm") ||
               ksh_command_token(args, "shade-swap-status")) {
        ksh_strncpy(resp,
                    "ERR: same-VA backend unavailable without safe VMA/PFN ownership\n",
                    sizeof(resp));
    } else if (!ksh_strncmp(args, "shade-swap-copy ", 16)) {
        const char *p = args + 16;
        pid_t tgid;
        uint64_t srcpage;
        uint64_t qpage;
        if (ksh_parse_tgid_strict(&p, &tgid) ||
            ksh_parse_hex_strict(&p, &srcpage) ||
            ksh_parse_hex_strict(&p, &qpage) || !ksh_args_end(p) ||
            !ksh_page_arg_ok(srcpage) || !ksh_page_arg_ok(qpage) ||
            srcpage == qpage) {
            ksh_strncpy(resp,
                        "ERR: usage shade-swap-copy <tgid> <src_page> <q_page>\n",
                        sizeof(resp));
        } else if (ksh_copy_page(tgid, (unsigned long)srcpage,
                                 (unsigned long)qpage, resp, sizeof(resp))) {
            if (!ksh_strlen(resp))
                ksh_strncpy(resp, "ERR: shade-swap-copy failed\n", sizeof(resp));
        }
    } else if (ksh_command_token(args, "shade-reap") &&
               ksh_args_end(args + 10)) {
        /* shade-reap: drop slots whose owner task/mm is gone */
        ksh_reap(resp, sizeof(resp));
    } else if (!ksh_strncmp(args, "shade-exec ", 11)) {
        /* shade-exec <tgid> <hexpage>: clear UXN on an aux page (e.g.
         * trampoline Q2) with no redirect rule. One-way. */
        const char *p = args + 11;
        pid_t tgid;
        uint64_t page;
        if (ksh_parse_tgid_strict(&p, &tgid) ||
            ksh_parse_hex_strict(&p, &page) || !ksh_args_end(p) ||
            !ksh_page_arg_ok(page) || (page & 0xFFFUL) ||
            !p_find_get_task_by_vpid || !p_get_task_mm) {
            ksh_strncpy(resp, "ERR: usage shade-exec <tgid> <hexpage>\n",
                        sizeof(resp));
        } else {
            void *task = p_find_get_task_by_vpid((int)tgid);
            if (!task || ksh_is_err(task)) {
                ksh_strncpy(resp, "ERR: no task\n", sizeof(resp));
            } else {
                void *mm = p_get_task_mm(task);
                int rc = -1;
                if (mm && !ksh_is_err(mm)) {
                    rc = ksh_make_exec(mm, (unsigned long)page);
                    if (p_mmput)
                        p_mmput(mm);
                }
                if (p_put_task_struct)
                    p_put_task_struct(task);
                ksh_strncpy(resp, rc == 0 ? "OK: exec set\n" : "ERR: exec failed\n",
                            sizeof(resp));
            }
        }
    } else if (!ksh_strncmp(args, "shade-mmap ", 11)) {
        /* shade-mmap <tgid>: mmap one RW page in target, print VA */
        const char *p = args + 11;
        pid_t tgid;
        if (ksh_parse_tgid_strict(&p, &tgid) || !ksh_args_end(p) ||
            !p_find_get_task_by_vpid || !p_get_task_mm) {
            ksh_strncpy(resp, "ERR: usage shade-mmap <tgid>\n", sizeof(resp));
        } else {
            void *task = p_find_get_task_by_vpid((int)tgid);
            if (!task || ksh_is_err(task)) {
                ksh_strncpy(resp, "ERR: no task\n", sizeof(resp));
            } else {
                void *mm = p_get_task_mm(task);
                if (!mm || ksh_is_err(mm)) {
                    ksh_strncpy(resp, "ERR: no mm\n", sizeof(resp));
                } else if (ksh_q_registry_full()) {
                    ksh_strncpy(resp, "ERR: Q registry full\n", sizeof(resp));
                    if (p_mmput)
                        p_mmput(mm);
                } else {
                    int map_locked = 0;
                    int registered = 0;
                    unsigned long a = ksh_map_page(task, mm, &map_locked);
                    char hbuf[32];
                    if (a && map_locked)
                        registered = !ksh_q_register(tgid, task, mm, a);
                    ksh_utoa_hex(a, hbuf);
                    if (!a) {
                        ksh_strncpy(resp,
                                    "ERR: mmap failed; MAP_LOCKED required; no Q registered\n",
                                    sizeof(resp));
                    } else if (!registered) {
                        ksh_strncpy(resp,
                                    "ERR: mmap Q registration failed (state=",
                                    sizeof(resp));
                        ksh_strncat(resp, ksh_map_lock_state(map_locked),
                                    sizeof(resp));
                        ksh_strncat(resp, ")\n", sizeof(resp));
                    } else {
                        ksh_strncpy(resp, "OK: mmap ", sizeof(resp));
                        ksh_strncat(resp, hbuf, sizeof(resp));
                        ksh_strncat(resp, " state=", sizeof(resp));
                        ksh_strncat(resp, ksh_map_lock_state(map_locked),
                                    sizeof(resp));
                        ksh_strncat(resp, "\n", sizeof(resp));
                    }
                    pr_info("[kfshade] shade-mmap tgid=%ld va=0x%lx state=%s registered=%d\n",
                            (long)tgid, a,
                            ksh_map_lock_state(map_locked), registered);
                    if (p_mmput)
                        p_mmput(mm);
                }
                if (p_put_task_struct)
                    p_put_task_struct(task);
            }
        }
    } else if (!ksh_strncmp(args, "shade-mmap-near ", 16)) {
        /* shade-mmap-near <tgid> <hexhint>: mmap one RW page in target
         * preferring VA near hint (for ±1MB ADR/literal pages). Prints
         * the VA; caller checks |Q-P| and refuses ADR pages if >1MB. */
        const char *p = args + 16;
        pid_t tgid;
        uint64_t hint;
        if (ksh_parse_tgid_strict(&p, &tgid) ||
            ksh_parse_hex_strict(&p, &hint) || !ksh_args_end(p) ||
            !ksh_page_arg_ok(hint) || !p_find_get_task_by_vpid ||
            !p_get_task_mm) {
            ksh_strncpy(resp, "ERR: usage shade-mmap-near <tgid> <hexhint>\n",
                        sizeof(resp));
        } else {
            void *task = p_find_get_task_by_vpid((int)tgid);
            if (!task || ksh_is_err(task)) {
                ksh_strncpy(resp, "ERR: no task\n", sizeof(resp));
            } else {
                void *mm = p_get_task_mm(task);
                if (!mm || ksh_is_err(mm)) {
                    ksh_strncpy(resp, "ERR: no mm\n", sizeof(resp));
                } else if (ksh_q_registry_full()) {
                    ksh_strncpy(resp, "ERR: Q registry full\n", sizeof(resp));
                    if (p_mmput)
                        p_mmput(mm);
                } else {
                    int map_locked = 0;
                    int registered = 0;
                    unsigned long a = ksh_map_page_near(
                        task, mm, (unsigned long)hint, &map_locked);
                    char hbuf[32];
                    if (a && map_locked)
                        registered = !ksh_q_register(tgid, task, mm, a);
                    ksh_utoa_hex(a, hbuf);
                    if (!a) {
                        ksh_strncpy(resp,
                                    "ERR: mmap failed; MAP_LOCKED required; no Q registered\n",
                                    sizeof(resp));
                    } else if (!registered) {
                        ksh_strncpy(resp,
                                    "ERR: mmap Q registration failed (state=",
                                    sizeof(resp));
                        ksh_strncat(resp, ksh_map_lock_state(map_locked),
                                    sizeof(resp));
                        ksh_strncat(resp, ")\n", sizeof(resp));
                    } else {
                        ksh_strncpy(resp, "OK: mmap ", sizeof(resp));
                        ksh_strncat(resp, hbuf, sizeof(resp));
                        ksh_strncat(resp, " state=", sizeof(resp));
                        ksh_strncat(resp, ksh_map_lock_state(map_locked),
                                    sizeof(resp));
                        ksh_strncat(resp, "\n", sizeof(resp));
                    }
                    pr_info("[kfshade] shade-mmap-near tgid=%ld hint=0x%llx va=0x%lx state=%s registered=%d\n",
                            (long)tgid, (unsigned long long)hint, a,
                            ksh_map_lock_state(map_locked), registered);
                    if (p_mmput)
                        p_mmput(mm);
                }
                if (p_put_task_struct)
                    p_put_task_struct(task);
            }
        }
    } else if (!ksh_strncmp(args, "shade-pte ", 10)) {
        /* shade-pte <tgid> <hexaddr>: dump the raw PTE word (bit54=UXN).
         * Diagnoses exec-permission faults vs stale TLB. */
        const char *p = args + 10;
        pid_t tgid;
        uint64_t vaddr;
        if (ksh_parse_tgid_strict(&p, &tgid) ||
            ksh_parse_hex_strict(&p, &vaddr) || !ksh_args_end(p) ||
            !vaddr || !p_find_get_task_by_vpid || !p_get_task_mm) {
            ksh_strncpy(resp, "ERR: usage shade-pte <tgid> <addr>\n",
                        sizeof(resp));
        } else {
            void *task = p_find_get_task_by_vpid((int)tgid);
            if (!task || ksh_is_err(task)) {
                ksh_strncpy(resp, "ERR: no task\n", sizeof(resp));
            } else {
                void *mm = p_get_task_mm(task);
                if (!mm || ksh_is_err(mm)) {
                    ksh_strncpy(resp, "ERR: no mm\n", sizeof(resp));
                } else {
                    uint64_t pte = ksh_pte_read(mm, vaddr & ~0xFFFUL);
                    char tmp[32];
                    ksh_utoa_hex(pte, tmp);
                    ksh_strncpy(resp, "PTE: ", sizeof(resp));
                    ksh_strncat(resp, tmp, sizeof(resp));
                    ksh_strncat(resp, (pte & KSH_PTE_UXN) ? " UXN=set\n" : " UXN=clear\n",
                                sizeof(resp));
                    if (p_mmput)
                        p_mmput(mm);
                }
                if (p_put_task_struct)
                    p_put_task_struct(task);
            }
        }
    } else if (!ksh_strncmp(args, "shade-read ", 11)) {
        /* shade-read <tgid> <hexaddr> <len>: hex-dump remote bytes
         * (≤224B per call; loop with offsets for pages). */
        const char *p = args + 11;
        pid_t tgid, parsed_len = 0;
        uint64_t vaddr;
        long len;
        if (ksh_parse_tgid_strict(&p, &tgid) ||
            ksh_parse_hex_strict(&p, &vaddr) ||
            ksh_parse_tgid_strict(&p, &parsed_len) || !ksh_args_end(p) ||
            !vaddr || parsed_len <= 0 || parsed_len > 224 ||
            !p_find_get_task_by_vpid || !p_get_task_mm ||
            !p_access_remote_vm) {
            ksh_strncpy(resp, "ERR: usage shade-read <tgid> <addr> <len<=224>\n",
                        sizeof(resp));
        } else {
            len = (long)parsed_len;
            void *task = p_find_get_task_by_vpid((int)tgid);
            if (!task || ksh_is_err(task)) {
                ksh_strncpy(resp, "ERR: no task\n", sizeof(resp));
            } else {
                void *mm = p_get_task_mm(task);
                if (!mm || ksh_is_err(mm)) {
                    ksh_strncpy(resp, "ERR: no mm\n", sizeof(resp));
                } else {
                    unsigned char buf[224];
                    int r = p_access_remote_vm(mm, (unsigned long)vaddr,
                                               buf, (int)len, 0);
                    if (r <= 0) {
                        ksh_strncpy(resp, "ERR: remote read failed\n",
                                    sizeof(resp));
                    } else {
                        static const char *hx = "0123456789abcdef";
                        int i;
                        ksh_strncpy(resp, "OK: ", sizeof(resp));
                        for (i = 0; i < r &&
                             ksh_strlen(resp) < (int)sizeof(resp) - 3; i++) {
                            char tmp[3];
                            tmp[0] = hx[(buf[i] >> 4) & 0xF];
                            tmp[1] = hx[buf[i] & 0xF];
                            tmp[2] = '\0';
                            ksh_strncat(resp, tmp, sizeof(resp));
                        }
                        ksh_strncat(resp, "\n", sizeof(resp));
                    }
                    if (p_mmput)
                        p_mmput(mm);
                }
                if (p_put_task_struct)
                    p_put_task_struct(task);
            }
        }
    } else if (!ksh_strncmp(args, "shade-write ", 12)) {
        /* shade-write <tgid> <hexaddr> <hexbytes>: patch remote memory
         * (≤64B; bytes given MS-first per byte, LE words need reversal —
         * same convention as kfrida write-mem). */
        const char *p = args + 12;
        pid_t tgid = 0;
        uint64_t vaddr = 0;
        unsigned char buf[64];
        int nbytes = 0;
        int ok = 1;
        int parse_error = 0;
        if (ksh_parse_tgid_strict(&p, &tgid))
            parse_error = 1;
        if (!parse_error && ksh_parse_hex_strict(&p, &vaddr))
            parse_error = 1;
        if (!parse_error) {
            while (*p == ' ') p++;
            if (!*p)
                ok = 0;
            while (*p && *p != ' ') {
                int hi, lo;
                char c1, c2;
                if (nbytes >= (int)sizeof(buf)) {
                    ok = 0;
                    break;
                }
                c1 = *p++;
                c2 = *p;
                if (!c2 || c2 == ' ') {
                    ok = 0;
                    break;
                }
                p++;
                hi = (c1 >= '0' && c1 <= '9') ? c1 - '0' :
                     (c1 >= 'a' && c1 <= 'f') ? c1 - 'a' + 10 :
                     (c1 >= 'A' && c1 <= 'F') ? c1 - 'A' + 10 : -1;
                lo = (c2 >= '0' && c2 <= '9') ? c2 - '0' :
                     (c2 >= 'a' && c2 <= 'f') ? c2 - 'a' + 10 :
                     (c2 >= 'A' && c2 <= 'F') ? c2 - 'A' + 10 : -1;
                if (hi < 0 || lo < 0) {
                    ok = 0;
                    break;
                }
                buf[nbytes++] = (unsigned char)((hi << 4) | lo);
            }
            if (*p && *p != ' ')
                ok = 0;
            if (!ksh_args_end(p))
                ok = 0;
        }
        if (parse_error || !vaddr || !ok || !nbytes ||
            !p_find_get_task_by_vpid || !p_get_task_mm ||
            !p_access_remote_vm) {
            ksh_strncpy(resp, "ERR: usage shade-write <tgid> <addr> <hex>\n",
                        sizeof(resp));
        } else {
            void *task = p_find_get_task_by_vpid((int)tgid);
            if (!task || ksh_is_err(task)) {
                ksh_strncpy(resp, "ERR: no task\n", sizeof(resp));
            } else {
                void *mm = p_get_task_mm(task);
                int wr = -1;
                if (mm && !ksh_is_err(mm)) {
                    wr = p_access_remote_vm(mm, (unsigned long)vaddr, buf,
                                            nbytes,
                                            KSH_FOLL_WRITE | KSH_FOLL_FORCE);
                    if (p_mmput)
                        p_mmput(mm);
                }
                if (p_put_task_struct)
                    p_put_task_struct(task);
                if (wr <= 0)
                    ksh_strncpy(resp, "ERR: remote write failed\n",
                                sizeof(resp));
                else
                    ksh_strncpy(resp, "OK: wrote\n", sizeof(resp));
            }
        }
    } else if (!ksh_strncmp(args, "shade-copy ", 11)) {
        /* shade-copy <tgid> <dst_q> <src_p>: copy one page in-target
         * (all in-kernel: one CTL instead of ~80 read/write round trips).
         * Used to clone the target page into Q before arming. */
        const char *p = args + 11;
        pid_t tgid;
        uint64_t dst, src;
        int copy_locked = 0;
        int copy_expected = 0;
        if (ksh_parse_tgid_strict(&p, &tgid) ||
            ksh_parse_hex_strict(&p, &dst) ||
            ksh_parse_hex_strict(&p, &src) || !ksh_args_end(p) ||
            !ksh_page_arg_ok(dst) || !ksh_page_arg_ok(src) ||
            dst == src || !p_find_get_task_by_vpid ||
            !p_get_task_mm || !p_access_remote_vm) {
            ksh_strncpy(resp, "ERR: usage shade-copy <tgid> <dst> <src>\n",
                        sizeof(resp));
        } else if (!__atomic_compare_exchange_n(&g_copy_busy,
                                                  &copy_expected, 1, 0,
                                                  __ATOMIC_ACQ_REL,
                                                  __ATOMIC_ACQUIRE)) {
            ksh_strncpy(resp, "ERR: copy buffer busy\n", sizeof(resp));
        } else {
            void *task;
            copy_locked = 1;
            task = p_find_get_task_by_vpid((int)tgid);
            if (!task || ksh_is_err(task)) {
                ksh_strncpy(resp, "ERR: no task\n", sizeof(resp));
            } else {
                void *mm = p_get_task_mm(task);
                if (!mm || ksh_is_err(mm)) {
                    ksh_strncpy(resp, "ERR: no mm\n", sizeof(resp));
                } else {
                    if (ksh_copy_shadow_page(task, mm, (pid_t)tgid, dst,
                                             src, resp, sizeof(resp)) &&
                        !ksh_strlen(resp))
                        ksh_strncpy(resp, "ERR: copy failed\n", sizeof(resp));
                    if (p_mmput)
                        p_mmput(mm);
                }
                if (p_put_task_struct)
                    p_put_task_struct(task);
            }
        }
        if (copy_locked)
            __atomic_store_n(&g_copy_busy, 0, __ATOMIC_RELEASE);
    } else if (!ksh_strncmp(args, "shade-scan ", 11)) {
        /* shade-scan <tgid> <hexpage>: report adrp/adr+lit counts so the
         * operator picks shadowable pages before spending slots. */
        const char *p = args + 11;
        pid_t tgid;
        uint64_t page;
        if (ksh_parse_tgid_strict(&p, &tgid) ||
            ksh_parse_hex_strict(&p, &page) || !ksh_args_end(p) ||
            !ksh_page_arg_ok(page) || (page & 0xFFFUL) ||
            !p_find_get_task_by_vpid || !p_get_task_mm ||
            !p_access_remote_vm) {
            ksh_strncpy(resp, "ERR: usage shade-scan <tgid> <hexpage>\n",
                        sizeof(resp));
        } else {
            void *task = p_find_get_task_by_vpid((int)tgid);
            if (!task || ksh_is_err(task)) {
                ksh_strncpy(resp, "ERR: no task\n", sizeof(resp));
            } else {
                void *mm = p_get_task_mm(task);
                if (!mm || ksh_is_err(mm)) {
                    ksh_strncpy(resp, "ERR: no mm\n", sizeof(resp));
                } else {
                    static unsigned char pg[0x1000];
                    int r = p_access_remote_vm(mm, (unsigned long)page,
                                               pg, 0x1000, 0);
                    int na = 0, nn = 0;
                    char abuf[32], nbuf[32];
                    if (r == 0x1000)
                        ksh_scan_pcrel(pg, &na, &nn);
                    ksh_strncpy(resp, r == 0x1000 ? "OK: adrp=" : "ERR: read failed ",
                                sizeof(resp));
                    if (r == 0x1000) {
                        ksh_utoa_hex((uint64_t)na, abuf);
                        ksh_utoa_hex((uint64_t)nn, nbuf);
                        ksh_strncat(resp, abuf, sizeof(resp));
                        ksh_strncat(resp, " near=", sizeof(resp));
                        ksh_strncat(resp, nbuf, sizeof(resp));
                        ksh_strncat(resp, "\n", sizeof(resp));
                    }
                    if (p_mmput)
                        p_mmput(mm);
                }
                if (p_put_task_struct)
                    p_put_task_struct(task);
            }
        }
    } else if (!ksh_strncmp(args, "shade-copy-tramp ", 17)) {
        /* shade-copy-tramp <tgid> <dst_q1> <src_p> <aux_q2>:
         * Pass-3 (adrp) + Pass-4 (cross-page branches via Q2
         * trampolines). Q2 should be adjacent to Q1 (same hole). */
        const char *p = args + 17;
        pid_t tgid;
        uint64_t dst, src, aux;
        int copy_locked = 0;
        int copy_expected = 0;
        if (ksh_parse_tgid_strict(&p, &tgid) ||
            ksh_parse_hex_strict(&p, &dst) ||
            ksh_parse_hex_strict(&p, &src) ||
            ksh_parse_hex_strict(&p, &aux) || !ksh_args_end(p) ||
            !ksh_page_arg_ok(dst) || !ksh_page_arg_ok(src) ||
            !ksh_page_arg_ok(aux) || dst == src || dst == aux ||
            !p_find_get_task_by_vpid || !p_get_task_mm ||
            !p_access_remote_vm) {
            ksh_strncpy(resp, "ERR: usage shade-copy-tramp <tgid> <dst> <src> <aux>\n",
                        sizeof(resp));
        } else if (!__atomic_compare_exchange_n(&g_copy_busy,
                                                  &copy_expected, 1, 0,
                                                  __ATOMIC_ACQ_REL,
                                                  __ATOMIC_ACQUIRE)) {
            ksh_strncpy(resp, "ERR: copy buffer busy\n", sizeof(resp));
        } else {
            void *task;
            copy_locked = 1;
            task = p_find_get_task_by_vpid((int)tgid);
            if (!task || ksh_is_err(task)) {
                ksh_strncpy(resp, "ERR: no task\n", sizeof(resp));
            } else {
                void *mm = p_get_task_mm(task);
                if (!mm || ksh_is_err(mm)) {
                    ksh_strncpy(resp, "ERR: no mm\n", sizeof(resp));
                } else {
                    if (ksh_copy_shadow_tramp(task, mm, dst, src, aux, resp,
                                              sizeof(resp)) &&
                        !ksh_strlen(resp))
                        ksh_strncpy(resp, "ERR: tramp copy failed\n",
                                    sizeof(resp));
                    if (p_mmput)
                        p_mmput(mm);
                }
                if (p_put_task_struct)
                    p_put_task_struct(task);
            }
        }
        if (copy_locked)
            __atomic_store_n(&g_copy_busy, 0, __ATOMIC_RELEASE);
    } else if (ksh_command_token(args, "shade-stat") &&
               ksh_args_end(args + 10)) {
        int i, n = 0;
        ksh_strncpy(resp, "SHADES:\n", sizeof(resp));
        for (i = 0; i < KSH_MAX_SLOTS; i++) {
            if (g_slots[i].active || g_slots[i].cleanup_failed) {
                char a[32], b[32], h[32], t[32];
                ksh_utoa_hex(g_slots[i].target_page, a);
                ksh_utoa_hex(g_slots[i].alias_va, b);
                ksh_utoa_hex(g_slots[i].hits, h);
                ksh_utoa_hex((uint64_t)g_slots[i].tgid, t);
                ksh_strncat(resp, "slot tgid=", sizeof(resp));
                ksh_strncat(resp, t, sizeof(resp));
                ksh_strncat(resp, " page=", sizeof(resp));
                ksh_strncat(resp, a, sizeof(resp));
                ksh_strncat(resp, " alias=", sizeof(resp));
                ksh_strncat(resp, b, sizeof(resp));
                ksh_strncat(resp, " hits=", sizeof(resp));
                ksh_strncat(resp, h, sizeof(resp));
                if (g_slots[i].cleanup_failed)
                    ksh_strncat(resp, " cleanup_failed", sizeof(resp));
                ksh_strncat(resp, "\n", sizeof(resp));
                pr_info("[kfshade] stat slot=%d tgid=%d page=0x%llx exec=0x%llx hits=%llu cleanup=%d\n",
                        i, (int)g_slots[i].tgid,
                        (unsigned long long)g_slots[i].target_page,
                        (unsigned long long)g_slots[i].alias_va,
                        (unsigned long long)g_slots[i].hits,
                        g_slots[i].cleanup_failed);
                n++;
            }
        }
        if (!n)
            ksh_strncat(resp, "(none)\n", sizeof(resp));
#if KSH_FAULT_DIAG
        {
            char v[32];
            ksh_utoa_hex(__atomic_load_n(&g_fault_calls, __ATOMIC_RELAXED), v);
            ksh_strncat(resp, "faults calls=", sizeof(resp));
            ksh_strncat(resp, v, sizeof(resp));
            ksh_utoa_hex(__atomic_load_n(&g_fault_esr, __ATOMIC_RELAXED), v);
            ksh_strncat(resp, " esr=", sizeof(resp));
            ksh_strncat(resp, v, sizeof(resp));
            ksh_utoa_hex(__atomic_load_n(&g_fault_far, __ATOMIC_RELAXED), v);
            ksh_strncat(resp, " far=", sizeof(resp));
            ksh_strncat(resp, v, sizeof(resp));
            ksh_utoa_hex(__atomic_load_n(&g_fault_reject_ec, __ATOMIC_RELAXED), v);
            ksh_strncat(resp, " rej_ec=", sizeof(resp));
            ksh_strncat(resp, v, sizeof(resp));
            ksh_utoa_hex(__atomic_load_n(&g_fault_reject_ifsc, __ATOMIC_RELAXED), v);
            ksh_strncat(resp, " rej_ifsc=", sizeof(resp));
            ksh_strncat(resp, v, sizeof(resp));
            ksh_utoa_hex(__atomic_load_n(&g_fault_reject_regs, __ATOMIC_RELAXED), v);
            ksh_strncat(resp, " rej_regs=", sizeof(resp));
            ksh_strncat(resp, v, sizeof(resp));
            ksh_utoa_hex(__atomic_load_n(&g_fault_reject_mm, __ATOMIC_RELAXED), v);
            ksh_strncat(resp, " rej_mm=", sizeof(resp));
            ksh_strncat(resp, v, sizeof(resp));
            ksh_utoa_hex(__atomic_load_n(&g_fault_reject_slot, __ATOMIC_RELAXED), v);
            ksh_strncat(resp, " rej_slot=", sizeof(resp));
            ksh_strncat(resp, v, sizeof(resp));
            ksh_utoa_hex(__atomic_load_n(&g_fault_reject_verify, __ATOMIC_RELAXED), v);
            ksh_strncat(resp, " rej_verify=", sizeof(resp));
            ksh_strncat(resp, v, sizeof(resp));
            ksh_utoa_hex(__atomic_load_n(&g_fault_target_calls, __ATOMIC_RELAXED), v);
            ksh_strncat(resp, " target_calls=", sizeof(resp));
            ksh_strncat(resp, v, sizeof(resp));
            ksh_utoa_hex(__atomic_load_n(&g_fault_target_esr, __ATOMIC_RELAXED), v);
            ksh_strncat(resp, " target_esr=", sizeof(resp));
            ksh_strncat(resp, v, sizeof(resp));
            ksh_utoa_hex(__atomic_load_n(&g_fault_target_far, __ATOMIC_RELAXED), v);
            ksh_strncat(resp, " target_far=", sizeof(resp));
            ksh_strncat(resp, v, sizeof(resp));
            ksh_strncat(resp, "\n", sizeof(resp));
        }
#endif
    } else if (!ksh_strncmp(args, "kprobe-hook ", 12)) {
        /* kprobe-hook <tgid> <hex_addr>: register kprobe at userspace addr */
        const char *p = args + 12;
        pid_t tgid;
        uint64_t addr;
        if (ksh_parse_tgid_strict(&p, &tgid) ||
            ksh_parse_hex_strict(&p, &addr) || !ksh_args_end(p)) {
            ksh_strncpy(resp, "ERR: usage kprobe-hook <tgid> <hex_addr>\n",
                        sizeof(resp));
        } else if (!p_register_kprobe || !p_unregister_kprobe) {
            ksh_strncpy(resp, "ERR: kprobe API unavailable\n", sizeof(resp));
        } else if (g_ksh_user_kprobe) {
            ksh_strncpy(resp, "ERR: kprobe already registered\n", sizeof(resp));
        } else {
            g_ksh_user_kp.addr = (void *)addr;
            g_ksh_user_kp.pre_handler = ksh_user_kprobe_pre;
            g_ksh_user_kp.post_handler = NULL;
            g_ksh_user_kp.fault_handler = NULL;
            int rc = p_register_kprobe(&g_ksh_user_kp);
            if (rc == 0) {
                g_ksh_user_kprobe = 1;
                g_ksh_user_tgid = (int)tgid;
                g_ksh_user_hits = 0;
                ksh_strncpy(resp, "OK: kprobe registered\n", sizeof(resp));
                pr_info("[kfshade] kprobe-hook tgid=%d addr=0x%llx\n",
                        (int)tgid, (unsigned long long)addr);
            } else {
                g_ksh_user_kp.addr = 0;
                ksh_strncpy(resp, "ERR: register_kprobe failed\n", sizeof(resp));
                pr_info("[kfshade] kprobe-hook failed tgid=%d addr=0x%llx rc=%d\n",
                        (int)tgid, (unsigned long long)addr, rc);
            }
        }
    } else if (!ksh_strncmp(args, "kprobe-unhook", 13) && ksh_args_end(args + 13)) {
        if (!g_ksh_user_kprobe) {
            ksh_strncpy(resp, "ERR: no kprobe registered\n", sizeof(resp));
        } else {
            p_unregister_kprobe(&g_ksh_user_kp);
            g_ksh_user_kprobe = 0;
            g_ksh_user_kp.addr = 0;
            ksh_strncpy(resp, "OK: kprobe unregistered\n", sizeof(resp));
        }
    } else if (!ksh_strncmp(args, "kprobe-stat", 11) && ksh_args_end(args + 11)) {
        char h[32];
        ksh_utoa_hex(g_ksh_user_hits, h);
        ksh_strncpy(resp, "KPROBE: ", sizeof(resp));
        ksh_strncat(resp, g_ksh_user_kprobe ? "active" : "inactive", sizeof(resp));
        ksh_strncat(resp, " hits=", sizeof(resp));
        ksh_strncat(resp, h, sizeof(resp));
        ksh_strncat(resp, "\n", sizeof(resp));
        if (g_ksh_user_kprobe) {
            int i;
            for (i = 0; i < 4; i++) {
                char idx[8], val[32];
                ksh_utoa_hex((uint64_t)i, idx);
                ksh_utoa_hex(g_ksh_user_last_args[i], val);
                ksh_strncat(resp, "arg", sizeof(resp));
                ksh_strncat(resp, idx, sizeof(resp));
                ksh_strncat(resp, "=0x", sizeof(resp));
                ksh_strncat(resp, val, sizeof(resp));
                ksh_strncat(resp, "\n", sizeof(resp));
            }
        }
    } else {
        ksh_strncpy(resp, "ERR: unknown command (shade-arm/shade-unarm/shade-swap-copy/shade-swap-arm/shade-swap-unarm/shade-swap-status/shade-stat/kprobe-hook/kprobe-unhook/kprobe-stat)\n",
                    sizeof(resp));
    }
send: {
        if (ctl_locked)
            __atomic_store_n(&g_ctl_busy, 0, __ATOMIC_RELEASE);
        /* Mirror kfrida's proven pattern: guard, ignore copy result,
         * always succeed (a failed reply must never fail the command). */
        if (out_msg && outlen > 0) {
            int len = ksh_strlen(resp);
            if (len >= outlen)
                len = outlen - 1;
            compat_copy_to_user(out_msg, resp, len + 1);
        }
        return 0;
    }
}

static unsigned long ksh_lookup(const char *name)
{
    unsigned long addr = kallsyms_lookup_name(name);
    if (addr && (addr & 0x8000000000000000UL))
        return addr;
    addr = symbol_lookup_name(name);
    if (addr && (addr & 0x8000000000000000UL))
        return addr;
    return 0;
}

static long kfshade_init(const char *args, const char *event, void *__user r)
{
    (void)args;
    (void)event;
    (void)r;
    p_task_pid_nr_ns =
        (typeof(p_task_pid_nr_ns))ksh_lookup("__task_pid_nr_ns");
    p_find_get_task_by_vpid =
        (typeof(p_find_get_task_by_vpid))ksh_lookup("find_get_task_by_vpid");
    p_put_task_struct =
        (typeof(p_put_task_struct))ksh_lookup("put_task_struct");
#ifdef KSH_LAB_TASK_LOOKUP
    p_find_task_by_vpid =
        (typeof(p_find_task_by_vpid))ksh_lookup("find_task_by_vpid");
    if (!p_put_task_struct)
        p_put_task_struct = ksh_lab_put_task_noop;
    if (!p_find_get_task_by_vpid)
        p_find_get_task_by_vpid = ksh_lab_find_get_task_by_vpid;
#else
    (void)0;
#endif
    p_get_task_mm =
        (typeof(p_get_task_mm))ksh_lookup("get_task_mm");
    p_mmput = (typeof(p_mmput))ksh_lookup("mmput");
    p_access_remote_vm =
        (typeof(p_access_remote_vm))ksh_lookup("access_remote_vm");
    p_probe_kernel_read =
        (typeof(p_probe_kernel_read))ksh_lookup("probe_kernel_read");
#ifndef KSH_LAB_TASK_LOOKUP
    if (!p_put_task_struct) {
        if (kp_task_compat_init(p_probe_kernel_read) == 0)
            p_put_task_struct = kp_put_task_struct;
    }
#endif
    p_kthread_create_on_node =
        (typeof(p_kthread_create_on_node))ksh_lookup("kthread_create_on_node");
    p_wake_up_process =
        (typeof(p_wake_up_process))ksh_lookup("wake_up_process");
    p_kthread_stop =
        (typeof(p_kthread_stop))ksh_lookup("kthread_stop");
    p_use_mm_k = (typeof(p_use_mm_k))ksh_lookup("use_mm");
    p_unuse_mm_k = (typeof(p_unuse_mm_k))ksh_lookup("unuse_mm");
    p_schedule = (typeof(p_schedule))ksh_lookup("schedule");
    p_vm_mmap = (typeof(p_vm_mmap))ksh_lookup("vm_mmap");
    p_flush_icache_range =
        (typeof(p_flush_icache_range))ksh_lookup("flush_icache_range");
    pr_info("[kfshade] resolve try flush_icache_range=%p\n",
            p_flush_icache_range);
    if (!p_flush_icache_range)
        p_flush_icache_range = (typeof(p_flush_icache_range))
            ksh_lookup("flush_icache_user_range");
    pr_info("[kfshade] resolve try flush_icache_user_range=%p\n",
            p_flush_icache_range);
    if (!p_flush_icache_range)
        p_flush_icache_range = (typeof(p_flush_icache_range))
            ksh_lookup("__flush_icache_range");
    pr_info("[kfshade] resolve try __flush_icache_range=%p\n",
            p_flush_icache_range);
    p_apply_to_page_range =
        (typeof(p_apply_to_page_range))ksh_lookup("apply_to_page_range");
    p_do_mem_abort_addr = (void *)ksh_lookup("do_mem_abort");
    p_register_kprobe =
        (typeof(p_register_kprobe))ksh_lookup("register_kprobe");
    p_unregister_kprobe =
        (typeof(p_unregister_kprobe))ksh_lookup("unregister_kprobe");
    pr_info("[kfshade] 0.2.0 init: pidns=%p find=%p mm=%p arm=%p apr=%p abort=%p\n",
            p_task_pid_nr_ns, p_find_get_task_by_vpid, p_get_task_mm,
            p_access_remote_vm, p_apply_to_page_range,
            p_do_mem_abort_addr);
    if (!p_task_pid_nr_ns || !p_find_get_task_by_vpid ||
        !p_put_task_struct || !p_get_task_mm || !p_mmput ||
        !p_access_remote_vm || !p_probe_kernel_read ||
        !p_apply_to_page_range || !p_do_mem_abort_addr ||
        !p_kthread_create_on_node || !p_wake_up_process ||
        !p_kthread_stop || !p_use_mm_k || !p_unuse_mm_k || !p_schedule ||
        !p_vm_mmap || !p_flush_icache_range) {
        pr_info("[kfshade] missing symbols, shading unavailable\n");
        return -1;
    }
    pr_info("[kfshade] ready (fault redirect + PTE split-view)\n");
    return 0;
}

static long kfshade_exit(void *__user reserved)
{
    int i;
    int unresolved = 0;
    int ctl_expected = 0;
    int ctl_held = 0;
    pid_t saved_tgid;
    (void)reserved;
    __atomic_store_n(&g_shutdown, 1, __ATOMIC_RELEASE);
    __atomic_fetch_or(&g_fault_state, KSH_FAULT_STATE_CLOSED,
                      __ATOMIC_ACQ_REL);
    if (ksh_reap_workers()) {
        pr_info("[kfshade] exit deferred: worker still live\n");
        goto fail;
    }
    if (ksh_wait_runtime_quiescent()) {
        if (ksh_reap_workers()) {
            pr_info("[kfshade] exit deferred: worker still live\n");
            goto fail;
        }
        if (ksh_wait_runtime_quiescent()) {
            pr_info("[kfshade] exit deferred: runtime busy\n");
            goto fail;
        }
    }
    if (!__atomic_compare_exchange_n(&g_ctl_busy, &ctl_expected, 1, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        pr_info("[kfshade] exit deferred: control busy\n");
        goto fail;
    }
    ctl_held = 1;
    if (ksh_reap_workers()) {
        pr_info("[kfshade] exit deferred: worker still live\n");
        goto fail;
    }
    if (ksh_wait_runtime_workers()) {
        pr_info("[kfshade] exit deferred: worker busy\n");
        goto fail;
    }
    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        if (__atomic_load_n(&g_slots[i].active, __ATOMIC_ACQUIRE))
            ksh_legacy_cleanup_failed(&g_slots[i]);
    }
    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        if (__atomic_load_n(&g_slots[i].active, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&g_slots[i].cleanup_failed, __ATOMIC_ACQUIRE)) {
            char dummy[64];
            saved_tgid = g_dbg_tgid;
            g_dbg_tgid = g_slots[i].tgid;
            ksh_unarm(g_slots[i].target_page, dummy, sizeof(dummy));
            g_dbg_tgid = saved_tgid;
        }
    }
    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        if (__atomic_load_n(&g_slots[i].active, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&g_slots[i].cleanup_failed, __ATOMIC_ACQUIRE))
            unresolved++;
    }
    if (unresolved) {
        pr_info("[kfshade] exit deferred: unresolved cleanup records=%d\n",
                unresolved);
        goto fail;
    }
    if (ksh_reap_workers() || ksh_wait_runtime_workers() ||
        ksh_runtime_workers_busy()) {
        pr_info("[kfshade] exit deferred: final worker check failed\n");
        goto fail;
    }
    if (ksh_hook_installed) {
        hook_unwrap(p_do_mem_abort_addr, (void *)ksh_before_abort,
                    (void *)ksh_after_abort);
        ksh_hook_installed = 0;
    }
    g_dbg_tgid = 0;
    ksh_q_remove_all();
    pr_info("[kfshade] unloaded, shades cleared\n");
    return 0;
fail:
    __atomic_store_n(&g_shutdown, 0, __ATOMIC_RELEASE);
    ksh_fault_state_reopen();
    if (ctl_held)
        __atomic_store_n(&g_ctl_busy, 0, __ATOMIC_RELEASE);
    return -1;
}

KPM_INIT(kfshade_init);
KPM_CTL0(kfshade_control0);
KPM_EXIT(kfshade_exit);
