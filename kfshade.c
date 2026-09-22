/* kfshade.c — PTE split-view shadow execution (zero .text writes).
 *
 * Adapted patterns from ptehooker (GPL-2.0, xiaokanghub; Kanxue方案C):
 * fault-driven UXN trap + ghost-exec redirect. Reworked for Samsung 4.19
 * realities discovered on-device:
 *  - NO data-symbol resolution (kallsyms is code-only here): ghost PFN is
 *    read back out of a vm_mmap'd page's own PTE instead of VA->PA math
 *    (ptehooker's physvirt_offset cannot resolve on this kernel).
 *  - Slot matching by TGID + mm-pin (ptehooker matches TID: misses worker
 *    threads on multithreaded targets).
 *  - No Java/ART stack: native pages only. No DBI yet (Pass-3 fallthrough
 *    REFUSES loudly; lab pages are crafted to need Pass-2 only).
 *
 * LAB PROTOCOL (see shade_lab.c):
 *  1. target mmaps RW page P, writes F (returns 12), calls P -> 12.
 *  2. target mmaps RW page Q (patched copy, returns 99).
 *  3. KPM shade-arm: alias_va A (VMA-less) -> Q's PFN (from Q's PTE);
 *     UXN-set page P; full TLB flush.
 *  4. call P -> fault (EC 0x20 perm) -> redirect A+off -> 99.
 *  5. reads of P (direct, /proc/pid/mem, GUP) -> original bytes (PFN kept).
 *  6. maps shows 2 anon RW pages only (benign); A invisible.
 */
#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <log.h>
#include <linux/printk.h>
#include <linux/uaccess.h>
#include <syscall.h>
#include <kputils.h>
#include <asm/current.h>
#include <asm/ptrace.h>

KPM_NAME("kfshade");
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
    if (!a || !b || n <= 0) return 0;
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
    long v;
    while (*s == ' ') s++;
    if (*s < '0' || *s > '9')
        return -1;
    v = ksh_strtol(s);
    return v > 0 ? v : -1;
}
static uint64_t ksh_strtoull_hex(const char *s)
{
    uint64_t v = 0;
    while (*s == ' ') s++;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    for (;;) {
        char c = *s++;
        if (c >= '0' && c <= '9') v = (v << 4) | (c - '0');
        else if (c >= 'a' && c <= 'f') v = (v << 4) | (c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (v << 4) | (c - 'A' + 10);
        else break;
    }
    return v;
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
static void (*p_put_task_struct)(void *task) = 0;
static void *(*p_get_task_mm)(void *task) = 0;
static void (*p_mmput)(void *mm) = 0;
static int (*p_access_remote_vm)(void *mm, unsigned long addr, void *buf,
                                 int len, unsigned int gup_flags) = 0;
static long (*p_probe_kernel_read)(void *dst, const void *src,
                                   unsigned long size) = 0;
static void *(*p_find_vma)(void *mm, unsigned long addr) = 0;
static void (*p_rb_erase)(void *node, void *root) = 0;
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
#define KSH_MAP_FIXED_NOREPLACE 0x100000u

static inline pid_t ksh_current_tgid(void)
{
    if (p_task_pid_nr_ns)
        return p_task_pid_nr_ns(current, KSH_PIDTYPE_TGID, 0);
    return 0;
}

/* ---- PTE helpers (ARM64 PTE layout is architectural, 4.19-safe) ---- */
#define KSH_PTE_VALID  (1UL << 0)
#define KSH_PTE_UXN    (1UL << 54)
#define KSH_PTE_PFN_MASK 0x0000FFFFFFFFF000UL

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
static int ksh_pte_write(void *mm, unsigned long va, uint64_t word)
{
    struct ksh_pte_op op;
    if (!p_apply_to_page_range)
        return -1;
    op.mode = 1;
    op.out_val = 0;
    op.write_val = word;
    return p_apply_to_page_range(mm, va & ~0xFFFUL, 0x1000, ksh_pte_op_cb,
                                 &op);
}
static inline void ksh_tlb_flush_all(void)
{
    __asm__ volatile("dsb ishst\n\t"
                     "tlbi vmalle1is\n\t"
                     "dsb ish\n\t"
                     "isb\n\t" ::: "memory");
}

/* ---- shadow slots ---- */
#define KSH_MAX_SLOTS 8
struct ksh_slot {
    int active;
    pid_t tgid;
    void *mm;               /* pinned ref while armed */
    uint64_t target_page;   /* UXN'd original page (reads see orig) */
    uint64_t target_orig_pte;
    uint64_t alias_va;      /* VMA-less executable alias */
    uint64_t alias_orig_pte;/* must be 0 (invalid) at install */
    uint64_t exec_base;     /* == alias_va (exec view base) */
    uint64_t hits;
    uint64_t pass3_refused;
};
static struct ksh_slot g_slots[KSH_MAX_SLOTS];
static pid_t g_dbg_tgid = 0; /* attach-equivalent: which tgid we serve */

static int ksh_mm_match(void)
{
    /* Called from atomic fault context: get_task_mm takes task_lock
     * (spinlock, atomic-safe); the running task holds its own mm ref so
     * our mmput can never drop the last ref here (no sleep possible). */
    void *cur_mm;
    int ok;
    if (!g_dbg_tgid || !p_get_task_mm || !p_mmput)
        return 0;
    cur_mm = p_get_task_mm(current);
    if (!cur_mm || ksh_is_err(cur_mm))
        return 0;
    /* find pinned mm for this tgid */
    ok = 0;
    {
        int i;
        for (i = 0; i < KSH_MAX_SLOTS; i++) {
            if (g_slots[i].active && g_slots[i].tgid == g_dbg_tgid &&
                g_slots[i].mm == cur_mm) {
                ok = 1;
                break;
            }
        }
    }
    p_mmput(cur_mm);
    return ok;
}

/* ---- fault handler (do_mem_abort before-hook, argno 3) ---- */
static void ksh_after_abort(hook_fargs6_t *args, void *udata)
{
    (void)args;
    (void)udata;
}
static void ksh_before_abort(hook_fargs6_t *args, void *udata)
{
    unsigned long far = (unsigned long)args->args[0];
    unsigned int esr = (unsigned int)args->args[1];
    struct pt_regs *regs = (struct pt_regs *)(uintptr_t)args->args[2];
    unsigned int ec, ifsc;
    unsigned long far_page;
    unsigned long *pc_ptr;
    pid_t tgid;
    int i;
    (void)udata;

    ec = (esr >> 26) & 0x3FU;
    if (ec != 0x20)
        return; /* not Instruction Abort from lower EL */
    ifsc = esr & 0x3FU;
    if (ifsc < 0x0CU || ifsc > 0x0FU)
        return; /* not permission fault (UXN trap signature) */
    /* F1: regs comes from hook args — validate readability BEFORE the
     * pc write. A stale/mismatched regs pointer here faults inside the
     * abort handler (nested el1_da panic). p_probe_kernel_read is
     * atomic-safe (fixup-based, no sleep). */
    if (!regs || !p_probe_kernel_read)
        return;
    {
        struct pt_regs tmp;
        if (p_probe_kernel_read(&tmp, regs, sizeof(tmp)) != 0)
            return;
    }

    tgid = ksh_current_tgid();
    if (g_dbg_tgid <= 0 || tgid != g_dbg_tgid)
        return;
    if (!ksh_mm_match())
        return; /* recycled pid with same number: ignore */

    far_page = far & ~0xFFFUL;
    pc_ptr = (unsigned long *)((char *)regs + 0x100); /* pt_regs->pc */

    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        struct ksh_slot *s = &g_slots[i];
        uint64_t off;
        if (!s->active || s->tgid != tgid)
            continue;
        if (s->target_page != far_page)
            continue;
        off = far - far_page;
        if (off >= 0x1000)
            continue;
        /* Pass-2 exact redirect into the executable alias view. */
        /* TEMP-DBG (redirect-death hunt): trace every redirect. */
        {
            static int ksh_dbg_n = 0;
            if (ksh_dbg_n < 8) {
                unsigned long long pc_before = 0;
                ksh_dbg_n++;
                if (!p_probe_kernel_read ||
                    p_probe_kernel_read(&pc_before,
                        (const void *)pc_ptr, 8) != 0)
                    pc_before = 0xBAD0ULL;
                pr_info("[kfshade] REDIRECT far=0x%lx esr=0x%x pc_reg=0x%llx resume=0x%lx slot_page=0x%llx exec=0x%llx off=0x%llx\n",
                        far, esr, pc_before,
                        (unsigned long)(s->exec_base + off),
                        (unsigned long long)s->target_page,
                        (unsigned long long)s->exec_base,
                        (unsigned long long)off);
            }
        }
        *pc_ptr = (unsigned long)(s->exec_base + off);
        args->skip_origin = 1;
        s->hits++;
        return;
    }
    /* No slot: NOT our trap (real UXN violation elsewhere, or Pass-3
     * traffic when DBI lands). Do not consume: let the kernel SIGSEGV
     * normally rather than masking a real crash. */
}

/* ---- VMA hole finder (4.19 rbtree: find_vma, no maple trees here) ---- */
struct ksh_vma_head {
    unsigned long vm_start;
    unsigned long vm_end;
};
static unsigned long ksh_find_hole(void *mm, unsigned long near,
                                   unsigned long range)
{
    unsigned long lo = near > range ? near - range : 0x10000UL;
    unsigned long hi = near + range;
    unsigned long a;
    if (!p_find_vma)
        return 0;
    for (a = (near & ~0xFFFUL); a >= lo && a < hi; ) {
        /* walk outward alternating; simple linear probe is fine for lab */
        void *vma = p_find_vma(mm, a);
        unsigned long vs = 0, ve = 0;
        if (vma && !ksh_is_err(vma)) {
            vs = ((struct ksh_vma_head *)vma)->vm_start;
            ve = ((struct ksh_vma_head *)vma)->vm_end;
        }
        if (!vma || ksh_is_err(vma) || a + 0x1000 <= vs) {
            /* candidate gap at a: verify PTE invalid too */
            uint64_t pte = ksh_pte_read(mm, a);
            if (!(pte & KSH_PTE_VALID))
                return a;
            a += 0x1000;
        } else {
            a = (ve + 0xFFFUL) & ~0xFFFUL;
            if (a <= ve)
                break;
        }
        if (a < lo)
            break;
    }
    return 0;
}

/* ---- CTL ---- */
static void *ksh_dbg_hook = 0;
static int ksh_hook_installed = 0;

/* VMA hide (unlink list+rbtree, keep PTEs). 4.19 == 5.4 offsets here
 * (verified empirically: pointer returned by find_vma must cover the
 * queried VA, else REFUSE). Leaves map_count stale (conservative side),
 * pages unreclaimable while hidden (fine: ghost must stay resident). */
static int ksh_hide_vma(void *mm, unsigned long va)
{
    void *vma, *prev, *next;
    unsigned long vs, ve;
    if (!p_find_vma || !p_rb_erase)
        return -1;
    vma = p_find_vma(mm, va);
    if (!vma || ksh_is_err(vma))
        return -1;
    vs = *(unsigned long *)vma;
    ve = *((unsigned long *)vma + 1);
    if (!(vs <= va && va < ve))
        return -2; /* layout mismatch: refuse rather than corrupt */
    p_rb_erase((char *)vma + 0x20, (char *)mm + 0x08);
    prev = *(void **)((char *)vma + 0x18);
    next = *(void **)((char *)vma + 0x10);
    if (prev)
        *(void **)((char *)prev + 0x10) = next;
    else
        *(void **)((char *)mm + 0x00) = next;
    if (next)
        *(void **)((char *)next + 0x18) = prev;
    return 0;
}

/* ---- in-target mmap worker (kthread + use_mm; CTL cannot mmap
 * directly since vm_mmap operates on current->mm) ---- */
struct ksh_map_work {
    void *mm;
    unsigned long len;
    unsigned long addr; /* result */
    unsigned long hint; /* 0 = anywhere; else preferred VA (no FIXED) */
    int done;
};
static int ksh_map_fn(void *data)
{
    struct ksh_map_work *w = (struct ksh_map_work *)data;
    unsigned long a = 0;
    if (!w || !w->mm || !p_use_mm_k || !p_unuse_mm_k || !p_vm_mmap)
        goto out;
    p_use_mm_k(w->mm);
    a = p_vm_mmap(0, w->hint, w->len, KSH_PROT_RW,
                  KSH_MAP_PRIVATE | KSH_MAP_ANON, 0);
    if (a && !ksh_is_err((const void *)a) && p_find_vma) {
        /* Pin the Q page against reclaim: the shade hides Q's VMA
         * from the rbtree, so an evicted Q could never fault back
         * in (find_vma fails -> SIGSEGV ~45ms after arm on a
         * thrashing phone). VM_LOCKED (bit 25) makes resident pages
         * unevictable; later faults mlock on arrival.
         * vm_area_struct (4.19, 64-bit): start+0 end+8 next+0x10
         * prev+0x18 rb+0x20 gap+0x38 mm+0x40 prot+0x48 flags+0x50. */
        void *vma = p_find_vma(w->mm, a);
        if (vma && !ksh_is_err(vma)) {
            unsigned long *fl = (unsigned long *)((char *)vma + 0x50);
            unsigned long before = *fl;
            *fl |= 0x02000000UL;
            /* TEMP-DBG: verify the lock write sticks. */
            pr_info("[kfshade] QLOCK vma=%p flags_before=0x%lx flags_after=0x%lx\n",
                    vma, before, *fl);
        } else {
            pr_info("[kfshade] QLOCK find_vma failed vma=%p\n", vma);
        }
    }
    p_unuse_mm_k(w->mm);
out:
    __atomic_store_n(&w->addr, a, __ATOMIC_RELEASE);
    __atomic_store_n(&w->done, 1, __ATOMIC_RELEASE);
    return 0;
}
/* mmap one RW page in target; returns VA or 0. Holds task ref across. */
static unsigned long ksh_map_page(void *task, void *mm)
{
    struct ksh_map_work work;
    void *th;
    unsigned long tries = 20000000UL;
    if (!task || !mm || !p_kthread_create_on_node || !p_wake_up_process ||
        !p_kthread_stop || !p_schedule)
        return 0;
    work.mm = mm;
    work.len = 0x1000;
    work.addr = 0;
    work.hint = 0;
    work.done = 0;
    th = p_kthread_create_on_node(ksh_map_fn, &work, -1, "kfshade_map");
    if (!th || ksh_is_err(th))
        return 0;
    p_wake_up_process(th);
    while (!__atomic_load_n(&work.done, __ATOMIC_ACQUIRE)) {
        if (!tries--)
            break;
        if ((tries & 0xFFUL) == 0)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    /* Fixed stop discipline (kfrida #8): never stop a live worker. */
    if (!__atomic_load_n(&work.done, __ATOMIC_ACQUIRE)) {
        pr_info("[kfshade] map worker stuck (leaked, not stopped)\n");
        return 0;
    }
    p_kthread_stop(th);
    {
        unsigned long a = __atomic_load_n(&work.addr, __ATOMIC_RELAXED);
        if (!a || ksh_is_err((void *)a))
            return 0;
        return a;
    }
}

/* mmap one RW page in target near hint (for ±1MB ADR/literal pages:
 * a Q within 1MB of P makes the whole page fixable). Falls back to
 * anywhere if the hint is occupied; caller must check distance. */
static int ksh_map_near_fn(void *data)
{
    struct ksh_map_work *w = (struct ksh_map_work *)data;
    unsigned long a = 0;
    int k;
    if (!w || !w->mm || !p_use_mm_k || !p_unuse_mm_k || !p_vm_mmap)
        goto out;
    p_use_mm_k(w->mm);
    /* k=0: the exact hint (gap planting). k>=1: swipe outward.
     * FIXED_NOREPLACE gives exact placement or nothing per attempt.
     * ±2048 pages (±8MB): top-down mmap zones are densely packed up
     * close; the free frontier is usually a few MB out. */
    for (k = 0; k <= 2048; k++) {
        unsigned long cand = w->hint + (unsigned long)k * 0x1000UL;
        a = p_vm_mmap(0, cand, w->len, KSH_PROT_RW,
                      KSH_MAP_PRIVATE | KSH_MAP_ANON |
                      KSH_MAP_FIXED_NOREPLACE, 0);
        if (a && !ksh_is_err((const void *)a))
            break;
        a = 0;
        if (w->hint < (unsigned long)k * 0x1000UL)
            continue;
        cand = w->hint - (unsigned long)k * 0x1000UL;
        a = p_vm_mmap(0, cand, w->len, KSH_PROT_RW,
                      KSH_MAP_PRIVATE | KSH_MAP_ANON |
                      KSH_MAP_FIXED_NOREPLACE, 0);
        if (a && !ksh_is_err((const void *)a))
            break;
        a = 0;
    }
    p_unuse_mm_k(w->mm);
out:
    __atomic_store_n(&w->addr, a, __ATOMIC_RELEASE);
    __atomic_store_n(&w->done, 1, __ATOMIC_RELEASE);
    return 0;
}
static unsigned long ksh_map_page_near(void *task, void *mm,
                                       unsigned long hint)
{
    struct ksh_map_work work;
    void *th;
    unsigned long tries = 20000000UL;
    if (!task || !mm || !p_kthread_create_on_node || !p_wake_up_process ||
        !p_kthread_stop || !p_schedule)
        return 0;
    work.mm = mm;
    work.len = 0x1000;
    work.addr = 0;
    work.hint = hint & ~0xFFFUL;
    work.done = 0;
    th = p_kthread_create_on_node(ksh_map_near_fn, &work, -1, "kfshade_map");
    if (!th || ksh_is_err(th))
        return 0;
    p_wake_up_process(th);
    while (!__atomic_load_n(&work.done, __ATOMIC_ACQUIRE)) {
        if (!tries--)
            break;
        if ((tries & 0xFFUL) == 0)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    if (!__atomic_load_n(&work.done, __ATOMIC_ACQUIRE)) {
        pr_info("[kfshade] map-near worker stuck (leaked, not stopped)\n");
        return 0;
    }
    p_kthread_stop(th);
    {
        unsigned long a = __atomic_load_n(&work.addr, __ATOMIC_RELAXED);
        if (!a || ksh_is_err((void *)a))
            return 0;
        return a;
    }
}

/* ---- Pass-4: cross-page branch trampolines (killer-C fix).
 *
 * B/BL are offset-based: safe INTRA-page, but a branch whose target
 * lies OUTSIDE the page mirrors into the void from Q (Q+off instead
 * of P+off). Same for far B.cond/CBZ/TBZ. Fix: rewrite far branches
 * in Q1 to bounce through trampolines in an adjacent aux page Q2:
 *  - far B/BL -> bl Q2slot; slot: adrp x16,Tpage; add x16,x16,#lo12;
 *    br/blr x16 (12B). Preserves link semantics (blr sets lr).
 *  - far B.cond/CBZ/TBZ -> same cond to Q2slot; slot: b T (4B).
 *    Taken-path bounces to the true target; fall-through stays in Q1.
 * Returns 0 with counts, -2 no room in Q2. buf2 must be zeroed.
 * src_p is the ORIGINAL page VA (branch targets are decoded from it);
 * q1 is where the rewritten copy executes (bl offsets computed to it). */
static int ksh_fixup_branches(unsigned char *b1, unsigned long src_p,
                              unsigned long q1,
                              unsigned char *b2, unsigned long q2,
                              int *n_br, int *n_cc)
{
    uint32_t *w = (uint32_t *)b1;
    uint32_t *t = (uint32_t *)b2;
    int i, nslots = 0, nbr = 0, ncc = 0;
    {
        static int fx_args_logged = 0;
        if (!fx_args_logged) {
            fx_args_logged = 1;
            pr_info("[kfshade] fixup_branches entry: src_p=0x%lx q1=0x%lx q2=0x%lx\n",
                    src_p, q1, q2);
        }
    }
    for (i = 0; i < 1024; i++) {
        uint32_t ins = w[i];
        unsigned long pc = src_p + (unsigned long)i * 4; /* ORIGIN */
        unsigned long qpc = q1 + (unsigned long)i * 4; /* rewrite site */
        long off = 0;
        unsigned long tgt = 0;
        int is_bl = 0, is_b = 0, is_cc = 0, cls = 0;
        if ((ins & 0xFC000000u) == 0x14000000u) { /* B */
            off = (long)((ins & 0x3FFFFFFu) << 2);
            if (off & 0x8000000L)
                off -= 0x10000000L;
            tgt = (unsigned long)((long)pc + off);
            is_b = 1;
            cls = 1;
        } else if ((ins & 0xFC000000u) == 0x94000000u) { /* BL */
            off = (long)((ins & 0x3FFFFFFu) << 2);
            if (off & 0x8000000L)
                off -= 0x10000000L;
            tgt = (unsigned long)((long)pc + off);
            is_bl = 1;
            cls = 1;
        } else if ((ins & 0xFF000010u) == 0x54000000u) { /* B.cond */
            long o = (long)(((ins >> 5) & 0x7FFFFu) << 2);
            if (o & 0x100000L)
                o -= 0x200000L;
            tgt = (unsigned long)((long)pc + o);
            is_cc = 1;
            cls = 2;
        } else if ((ins & 0x7F000000u) == 0x34000000u) { /* CBZ/CBNZ */
            long o = (long)(((ins >> 5) & 0x7FFFFu) << 2);
            if (o & 0x100000L)
                o -= 0x200000L;
            tgt = (unsigned long)((long)pc + o);
            is_cc = 1;
            cls = 3;
        } else if ((ins & 0x7F000000u) == 0x36000000u) { /* TBZ/TBNZ */
            long o = (long)(((ins >> 5) & 0x3FFFu) << 2);
            if (o & 0x8000L)
                o -= 0x10000L;
            tgt = (unsigned long)((long)pc + o);
            is_cc = 1;
            cls = 4;
        } else {
            continue;
        }
        if (tgt >= src_p && tgt < src_p + 0x1000UL)
            continue; /* intra-page: safe as-is */
        if (nslots * 32 + 32 > 4096)
            return -2;
        /* Uniform 32B stride (8 words). LR PROTOCOL (the whole game):
         * the Q1->slot hop is ALWAYS `b` (never `bl`), so the caller's
         * return address (lr at redirect time) survives the entire chain.
         * B slot: adrp/add/br (ends inside T, no return).
         * BL slot: str lr; adrp/add; blr; ldr lr; b Q1next (resume Q1
         *   AFTER the rewritten branch with lr intact).
         * cond slot: b T. */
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
            /* 28B linked slot for BL (stride 32):
             *   str x30,[sp,#-16]!; adrp x16,Tpage; add x16,x16,#lo;
             *   blr x16; ldr x30,[sp],#16; b Q1next; nop
             * Q1next = qpc+4 (the insn after the rewritten BL). lr is
             * the CALLER's (M+4) on entry (hop was `b`) and still is at
             * Q1next: the chain returns to main through Q1's own rets. */
            unsigned long tpage = tgt & ~0xFFFUL;
            unsigned int lo12 = (unsigned int)(tgt & 0xFFFUL);
            unsigned long slot = q2 + (unsigned long)nslots * 32;
            unsigned long qnext = qpc + 4;
            long dp = ((long)tpage - (long)(slot & ~0xFFFUL)) >> 12;
            long nm = dp;
            uint32_t nu;
            long so = (long)slot - (long)qpc; /* hop b: target = insn addr + off */
            long bo = (long)qnext - (long)(slot + 20); /* tail b sits at slot+20 */
            if (so >= 0x8000000L || so < -0x8000000L)
                return -2;
            if (nm >= 0x100000L || nm < -0x100000L)
                return -2;
            if (bo >= 0x8000000L || bo < -0x8000000L)
                return -2;
            nu = (uint32_t)(nm & 0x1FFFFFL);
            w[i] = 0x14000000u | ((((uint32_t)(so >> 2)) & 0x3FFFFFFu));
            {
                static int hop_logged = 0;
                if (!hop_logged && is_bl) {
                    hop_logged = 1;
                    pr_info("[kfshade] first BL hop: i=%d ins=%08x tgt=0x%lx slot=0x%lx qpc=0x%lx so=0x%lx w=0x%x\n",
                            i, ins, tgt, slot, qpc, (unsigned long)so, w[i]);
                }
            }
            t[nslots * 8 + 0] = 0xF81F0FFEu; /* str x30,[sp,#-16]! */
            t[nslots * 8 + 1] = 0x90000000u | ((nu & 3u) << 29) |
                                (((nu >> 2) & 0x7FFFFu) << 5) | 16u;
            t[nslots * 8 + 2] = 0x91000000u | ((uint32_t)lo12 << 10) |
                                (16u << 5) | 16u;
            t[nslots * 8 + 3] = 0xD63F0200u; /* blr x16 */
            t[nslots * 8 + 4] = 0xF84107FEu; /* ldr x30,[sp],#16 */
            t[nslots * 8 + 5] = 0x14000000u |
                                ((((uint32_t)(bo >> 2)) & 0x3FFFFFFu));
            t[nslots * 8 + 6] = 0xD503201Fu; /* nop */
            t[nslots * 8 + 7] = 0xD503201Fu; /* nop */
            nslots++;
            nbr++;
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

/* Clear UXN on an aux page (trampolines, XOL-style scratch) WITHOUT
 * creating a redirect rule. One-way; the page stays executable until
 * unmapped. Needed because fresh anon RW pages fault on fetch. */
static int ksh_make_exec(void *mm, unsigned long page)
{
    uint64_t pte;
    if (!mm || !p_apply_to_page_range)
        return -1;
    page &= ~0xFFFUL;
    pte = ksh_pte_read(mm, page);
    if (!(pte & KSH_PTE_VALID))
        return -2;
    if (ksh_pte_write(mm, page, pte & ~KSH_PTE_UXN))
        return -3;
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
                off <<= 2;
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
    unsigned long s, e;
    int done;
};
static int ksh_flush_fn(void *data)
{
    struct ksh_flush_work *w = (struct ksh_flush_work *)data;
    if (!w || !w->mm || !p_use_mm_k || !p_unuse_mm_k || !p_flush_icache_range)
        goto out;
    p_use_mm_k(w->mm);
    p_flush_icache_range(w->s, w->e);
    p_unuse_mm_k(w->mm);
out:
    __atomic_store_n(&w->done, 1, __ATOMIC_RELEASE);
    return 0;
}
/* Flush [s,e) I-cache on mm. mm must be held by the caller across
 * the synchronous worker. Returns 0 on flushed, -1 otherwise. */
static int ksh_flush_icache(void *mm, unsigned long s, unsigned long e)
{
    struct ksh_flush_work work;
    void *th;
    unsigned long tries = 20000000UL;
    if (!mm || !p_kthread_create_on_node || !p_wake_up_process ||
        !p_kthread_stop || !p_schedule || !p_flush_icache_range)
        return -1;
    work.mm = mm;
    work.s = s;
    work.e = e;
    work.done = 0;
    th = p_kthread_create_on_node(ksh_flush_fn, &work, -1, "kfshade_flush");
    if (!th || ksh_is_err(th))
        return -1;
    p_wake_up_process(th);
    while (!__atomic_load_n(&work.done, __ATOMIC_ACQUIRE)) {
        if (!tries--)
            break;
        if ((tries & 0xFFUL) == 0)
            p_schedule();
        else
            __asm__ volatile("yield" ::: "memory");
    }
    if (!__atomic_load_n(&work.done, __ATOMIC_ACQUIRE))
        return -1; /* worker leaked; never stop a live one */
    p_kthread_stop(th);
    return 0;
}

static int ksh_arm(pid_t tgid, unsigned long target_page,
                   unsigned long q_page, char *resp, int rlen)
{
    void *task = 0, *mm = 0;
    uint64_t q_pte = 0, t_pte = 0;
    int slot = -1, i;
    if (tgid <= 0 || !p_find_get_task_by_vpid || !p_get_task_mm ||
        !p_apply_to_page_range || !p_rb_erase)
        return -1;
    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        if (!g_slots[i].active && slot < 0)
            slot = i;
    }
    if (slot < 0)
        return -1;
    target_page &= ~0xFFFUL;
    q_page &= ~0xFFFUL;
    task = p_find_get_task_by_vpid((int)tgid);
    if (!task || ksh_is_err(task))
        return -2;
    mm = p_get_task_mm(task);
    if (!mm || ksh_is_err(mm)) {
        if (p_put_task_struct)
            p_put_task_struct(task);
        return -2;
    }
    q_pte = ksh_pte_read(mm, q_page);
    if (!(q_pte & KSH_PTE_VALID) || !(q_pte & (1UL << 10))) {
        pr_info("[kfshade] Q page not present (pte=0x%llx), fault it in first\n",
                (unsigned long long)q_pte);
        goto fail;
    }
    t_pte = ksh_pte_read(mm, target_page);
    if (!(t_pte & KSH_PTE_VALID)) {
        pr_info("[kfshade] target page not present\n");
        goto fail;
    }
    /* NO-HIDE experiment: hiding Q's VMA was assumed to pin it
     * ("unreclaimable = resident"), but every armed target dies with
     * SIGSEGV ~40-100ms after the first redirect and no second fault
     * is ever consumed. Prime suspect: the hidden page gets reclaimed
     * under pressure and can never fault back in (find_vma fails on a
     * hidden VMA -> SIGSEGV). Q stays a normal visible anon RW page
     * (VM_LOCKED at map time keeps it resident); scanners checksum
     * .text, not anon heap, so the concealment loss is acceptable.
     * Revert by re-enabling the block below. */
#if 0
    /* Hide Q's VMA (PTEs stay; page becomes unreclaimable = resident). */
    if (ksh_hide_vma(mm, q_page)) {
        pr_info("[kfshade] hide-vma failed for 0x%lx\n", q_page);
        goto fail;
    }
#endif
    /* Flip Q executable in place (clear UXN only; PFN/perms untouched).
     * SELinux execmem checks live on the mmap/mprotect path, not on
     * PTE faults, so this stays silent. */
    /* TEMP-DBG: log both PTEs across the flip. */
    pr_info("[kfshade] FLIP tpage=0x%lx t_pte=0x%llx qpage=0x%lx q_pte=0x%llx\n",
            target_page, (unsigned long long)t_pte,
            q_page, (unsigned long long)q_pte);
    if (ksh_pte_write(mm, q_page, q_pte & ~KSH_PTE_UXN)) {
        pr_info("[kfshade] Q exec flip failed\n");
        goto fail;
    }
    /* UXN-set the target page (reads keep original PFN+bytes). */
    if (ksh_pte_write(mm, target_page, t_pte | KSH_PTE_UXN)) {
        ksh_pte_write(mm, q_page, q_pte);
        goto fail;
    }
    ksh_tlb_flush_all();

    g_slots[slot].active = 1;
    g_slots[slot].tgid = tgid;
    g_slots[slot].mm = mm; /* pinned ref; released on unarm */
    g_slots[slot].target_page = target_page;
    g_slots[slot].target_orig_pte = t_pte;
    g_slots[slot].alias_va = q_page;
    g_slots[slot].alias_orig_pte = q_pte;
    g_slots[slot].exec_base = q_page;
    g_slots[slot].hits = 0;
    g_slots[slot].pass3_refused = 0;
    if (p_put_task_struct)
        p_put_task_struct(task);

    /* Lazily hook do_mem_abort once. */
    if (!ksh_hook_installed && p_do_mem_abort_addr) {
        hook_err_t herr = hook_wrap(p_do_mem_abort_addr, 3,
                                    (void *)ksh_before_abort,
                                    (void *)ksh_after_abort, 0);
        if (!herr) {
            ksh_hook_installed = 1;
            pr_info("[kfshade] hooked do_mem_abort\n");
        } else {
            pr_info("[kfshade] hook_wrap(do_mem_abort) failed: %d\n",
                    (int)herr);
        }
    }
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
fail:
    if (mm && p_mmput)
        p_mmput(mm);
    if (p_put_task_struct)
        p_put_task_struct(task);
    return -2;
}

static int ksh_unarm(unsigned long target_page, char *resp, int rlen)
{
    int i;
    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        struct ksh_slot *s = &g_slots[i];
        void *task = 0, *mm = 0;
        if (!s->active || s->target_page != (target_page & ~0xFFFUL))
            continue;
        /* H6: page-only key can unarm another target's slot when page
         * VAs collide (or pid recycled). Require tgid match while an
         * attach is live. */
        if (g_dbg_tgid > 0 && s->tgid != g_dbg_tgid)
            continue;
        /* Best-effort restore (target may be gone; ignore errors).
         * Only touch PTEs if the pinned task still owns this tgid
         * (pid-reuse guard, same lesson as kfrida 2.7.4). */
        if (g_dbg_tgid > 0 && p_find_get_task_by_vpid) {
            task = p_find_get_task_by_vpid((int)s->tgid);
            if (task && !ksh_is_err(task)) {
                mm = p_get_task_mm(task);
                if (mm && !ksh_is_err(mm)) {
                    /* verify pinned mm matches live mm */
                    if (mm == s->mm) {
                        ksh_pte_write(mm, s->target_page,
                                      s->target_orig_pte);
                        /* restore Q's exact saved PTE (VMA stays hidden:
                         * one leaked page per hook, freed on exit) */
                        ksh_pte_write(mm, s->alias_va,
                                      s->alias_orig_pte);
                        ksh_tlb_flush_all();
                    }
                    if (p_mmput)
                        p_mmput(mm);
                }
                if (p_put_task_struct)
                    p_put_task_struct(task);
            }
        }
        if (s->mm && p_mmput)
            p_mmput(s->mm);
        s->active = 0;
        s->mm = 0;
        ksh_strncpy(resp, "OK: shade unarmed\n", rlen);
        pr_info("[kfshade] unarmed slot=%d\n", i);
        return 0;
    }
    ksh_strncpy(resp, "ERR: no such shade\n", rlen);
    return -1;
}

/* Reap slots whose owner is gone (task dead or pid recycled to a
 * different mm). Dead tables need no PTE restore; just drop the pin.
 * Frees slots for reuse; run before a fresh arming session. */
static int ksh_reap(char *resp, int rlen)
{
    int i, n = 0;
    char nbuf[32];
    if (!p_find_get_task_by_vpid || !p_get_task_mm)
        return -1;
    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        struct ksh_slot *s = &g_slots[i];
        void *task = 0, *mm = 0;
        int dead;
        if (!s->active)
            continue;
        task = p_find_get_task_by_vpid((int)s->tgid);
        if (task && !ksh_is_err(task)) {
            mm = p_get_task_mm(task);
            if (mm && !ksh_is_err(mm) && mm == s->mm) {
                /* owner alive: keep */
                if (p_mmput)
                    p_mmput(mm);
                if (p_put_task_struct)
                    p_put_task_struct(task);
                continue;
            }
            if (mm && !ksh_is_err(mm) && p_mmput)
                p_mmput(mm);
            if (p_put_task_struct)
                p_put_task_struct(task);
        }
        dead = 1;
        (void)dead;
        if (s->mm && p_mmput)
            p_mmput(s->mm);
        s->active = 0;
        s->mm = 0;
        n++;
        pr_info("[kfshade] reaped slot=%d ex-tgid=%d\n", i, (int)s->tgid);
    }
    ksh_strncpy(resp, "OK: reaped ", rlen);
    ksh_utoa_hex((uint64_t)n, nbuf);
    ksh_strncat(resp, nbuf, rlen);
    ksh_strncat(resp, " slots\n", rlen);
    return 0;
}

static long kfshade_control0(const char *args, char *__user out_msg,
                             int outlen)
{
    char resp[512];
    ksh_strncpy(resp, "", sizeof(resp));
    if (!args || !*args) {
        ksh_strncpy(resp, "ERR: empty command\n", sizeof(resp));
        goto send;
    }
    if (!ksh_strncmp(args, "shade-arm ", 10)) {
        /* shade-arm <tgid> <target_page_hex> <q_page_hex> */
        const char *p = args + 10;
        long tgid = ksh_parse_tgid(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        uint64_t tpage = ksh_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        uint64_t qpage = ksh_strtoull_hex(p);
        if (tgid <= 0 || !tpage || !qpage) {
            ksh_strncpy(resp, "ERR: usage shade-arm <tgid> <target_page> <q_page>\n",
                        sizeof(resp));
        } else {
            g_dbg_tgid = (pid_t)tgid;
            if (ksh_arm(tgid, (unsigned long)tpage, (unsigned long)qpage,
                        resp, sizeof(resp)))
                ksh_strncpy(resp, "ERR: shade-arm failed (see dmesg)\n",
                            sizeof(resp));
        }
    } else if (!ksh_strncmp(args, "shade-unarm ", 12)) {
        uint64_t tpage = ksh_strtoull_hex(args + 12);
        if (!tpage)
            ksh_strncpy(resp, "ERR: usage shade-unarm <target_page>\n",
                        sizeof(resp));
        else
            ksh_unarm((unsigned long)tpage, resp, sizeof(resp));
    } else if (!ksh_strncmp(args, "shade-reap", 11)) {
        /* shade-reap: drop slots whose owner task/mm is gone */
        ksh_reap(resp, sizeof(resp));
    } else if (!ksh_strncmp(args, "shade-exec ", 11)) {
        /* shade-exec <tgid> <hexpage>: clear UXN on an aux page (e.g.
         * trampoline Q2) with no redirect rule. One-way. */
        const char *p = args + 11;
        long tgid = ksh_parse_tgid(p);
        uint64_t page;
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        page = ksh_strtoull_hex(p);
        if (tgid <= 0 || !page || (page & 0xFFFUL) ||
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
        long tgid = ksh_parse_tgid(args + 11);
        if (tgid <= 0 || !p_find_get_task_by_vpid || !p_get_task_mm) {
            ksh_strncpy(resp, "ERR: usage shade-mmap <tgid>\n", sizeof(resp));
        } else {
            void *task = p_find_get_task_by_vpid((int)tgid);
            if (!task || ksh_is_err(task)) {
                ksh_strncpy(resp, "ERR: no task\n", sizeof(resp));
            } else {
                void *mm = p_get_task_mm(task);
                if (!mm || ksh_is_err(mm)) {
                    ksh_strncpy(resp, "ERR: no mm\n", sizeof(resp));
                } else {
                    unsigned long a = ksh_map_page(task, mm);
                    char hbuf[32];
                    ksh_utoa_hex(a, hbuf);
                    ksh_strncpy(resp, a ? "OK: mmap " : "ERR: mmap failed ",
                                sizeof(resp));
                    ksh_strncat(resp, hbuf, sizeof(resp));
                    ksh_strncat(resp, "\n", sizeof(resp));
                    pr_info("[kfshade] shade-mmap tgid=%ld va=0x%lx\n",
                            tgid, a);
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
        long tgid = ksh_parse_tgid(p);
        uint64_t hint;
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        hint = ksh_strtoull_hex(p);
        if (tgid <= 0 || !hint || !p_find_get_task_by_vpid ||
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
                } else {
                    unsigned long a = ksh_map_page_near(task, mm,
                                                        (unsigned long)hint);
                    char hbuf[32];
                    ksh_utoa_hex(a, hbuf);
                    ksh_strncpy(resp, a ? "OK: mmap " : "ERR: mmap failed ",
                                sizeof(resp));
                    ksh_strncat(resp, hbuf, sizeof(resp));
                    ksh_strncat(resp, "\n", sizeof(resp));
                    pr_info("[kfshade] shade-mmap-near tgid=%ld hint=0x%llx va=0x%lx\n",
                            tgid, (unsigned long long)hint, a);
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
        long tgid = ksh_parse_tgid(p);
        uint64_t vaddr;
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        vaddr = ksh_strtoull_hex(p);
        if (tgid <= 0 || !vaddr || !p_find_get_task_by_vpid ||
            !p_get_task_mm) {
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
        long tgid = ksh_parse_tgid(p);
        uint64_t vaddr;
        long len;
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        vaddr = ksh_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        len = ksh_strtol(p);
        if (tgid <= 0 || !vaddr || len <= 0 || len > 224 ||
            !p_find_get_task_by_vpid || !p_get_task_mm ||
            !p_access_remote_vm) {
            ksh_strncpy(resp, "ERR: usage shade-read <tgid> <addr> <len<=224>\n",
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
        long tgid = ksh_parse_tgid(p);
        uint64_t vaddr;
        unsigned char buf[64];
        int nbytes = 0;
        int ok = 1;
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        vaddr = ksh_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        while (*p && nbytes < (int)sizeof(buf)) {
            int hi, lo;
            char c1 = *p++;
            /* Odd-length tail: require the second nibble to exist
             * BEFORE consuming (the old code read 1 past NUL). */
            char c2 = *p ? *p++ : '\0';
            if (!c2) { ok = 0; break; }
            hi = (c1 >= '0' && c1 <= '9') ? c1 - '0' :
                 (c1 >= 'a' && c1 <= 'f') ? c1 - 'a' + 10 :
                 (c1 >= 'A' && c1 <= 'F') ? c1 - 'A' + 10 : -1;
            lo = (c2 >= '0' && c2 <= '9') ? c2 - '0' :
                 (c2 >= 'a' && c2 <= 'f') ? c2 - 'a' + 10 :
                 (c2 >= 'A' && c2 <= 'F') ? c2 - 'A' + 10 : -1;
            if (hi < 0 || lo < 0) { ok = 0; break; }
            buf[nbytes++] = (unsigned char)((hi << 4) | lo);
        }
        if (tgid <= 0 || !vaddr || !ok || !nbytes ||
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
        long tgid = ksh_parse_tgid(p);
        uint64_t dst, src;
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        dst = ksh_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        src = ksh_strtoull_hex(p);
        if (tgid <= 0 || !dst || !src || !p_find_get_task_by_vpid ||
            !p_get_task_mm || !p_access_remote_vm) {
            ksh_strncpy(resp, "ERR: usage shade-copy <tgid> <dst> <src>\n",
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
                    int r = p_access_remote_vm(mm, (unsigned long)src, pg,
                                               0x1000, 0);
                    int w = -1, fx = -9, n_adrp = 0, ref_off = 0, fl = -1;
                    if (r == 0x1000 && (src & 0xFFFUL) == 0 &&
                        (dst & 0xFFFUL) == 0)
                        /* Pass-3 on the buffer BEFORE it touches Q. */
                        fx = ksh_fixup_pcrel(pg, (unsigned long)src,
                                             (unsigned long)dst,
                                             &n_adrp, &ref_off);
                    if (r == 0x1000 && fx == 0)
                        w = p_access_remote_vm(mm, (unsigned long)dst, pg,
                                               0x1000, KSH_FOLL_WRITE |
                                                        KSH_FOLL_TOUCH |
                                                        KSH_FOLL_FORCE);
                    if (w == 0x1000)
                        /* H2: make the new bytes fetchable (borrowed
                         * on target mm inside the worker). */
                        fl = ksh_flush_icache(mm, (unsigned long)dst,
                                              (unsigned long)dst + 0x1000);
                    if (p_mmput)
                        p_mmput(mm);
                    if (r != 0x1000) {
                        ksh_strncpy(resp, "ERR: copy failed\n",
                                    sizeof(resp));
                    } else if ((src & 0xFFFUL) || (dst & 0xFFFUL)) {
                        ksh_strncpy(resp, "ERR: copy addrs must be page-aligned\n",
                                    sizeof(resp));
                    } else if (fx == -1) {
                        char obuf[32];
                        ksh_strncpy(resp, "ERR: refuse ADR/literal at +",
                                    sizeof(resp));
                        ksh_utoa_hex((uint64_t)ref_off, obuf);
                        ksh_strncat(resp, obuf, sizeof(resp));
                        ksh_strncat(resp, " (Q too far)\n", sizeof(resp));
                    } else if (fx == -2) {
                        char obuf[32];
                        ksh_strncpy(resp, "ERR: refuse ADRP out of range at +",
                                    sizeof(resp));
                        ksh_utoa_hex((uint64_t)ref_off, obuf);
                        ksh_strncat(resp, obuf, sizeof(resp));
                        ksh_strncat(resp, "\n", sizeof(resp));
                    } else if (w != 0x1000) {
                        ksh_strncpy(resp, "ERR: copy failed\n",
                                    sizeof(resp));
                    } else {
                        char nbuf[32];
                        ksh_strncpy(resp, "OK: page copied (fixup ",
                                    sizeof(resp));
                        ksh_utoa_hex((uint64_t)n_adrp, nbuf);
                        ksh_strncat(resp, nbuf, sizeof(resp));
                        ksh_strncat(resp, " adrp, icache ",
                                    sizeof(resp));
                        ksh_strncat(resp, fl == 0 ? "ok" : "SKIP",
                                    sizeof(resp));
                        ksh_strncat(resp, ")\n", sizeof(resp));
                    }
                    pr_info("[kfshade] shade-copy tgid=%ld r=%d w=%d fixup=%d nadpr=%d refoff=0x%x flush=%d\n",
                            tgid, r, w, fx, n_adrp, ref_off, fl);
                }
                if (p_put_task_struct)
                    p_put_task_struct(task);
            }
        }
    } else if (!ksh_strncmp(args, "shade-scan ", 11)) {
        /* shade-scan <tgid> <hexpage>: report adrp/adr+lit counts so the
         * operator picks shadowable pages before spending slots. */
        const char *p = args + 11;
        long tgid = ksh_parse_tgid(p);
        uint64_t page;
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        page = ksh_strtoull_hex(p);
        if (tgid <= 0 || !page || (page & 0xFFFUL) ||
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
        long tgid = ksh_parse_tgid(p);
        uint64_t dst, src, aux;
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        dst = ksh_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        src = ksh_strtoull_hex(p);
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        aux = ksh_strtoull_hex(p);
        if (tgid <= 0 || !dst || !src || !aux ||
            (dst & 0xFFFUL) || (src & 0xFFFUL) || (aux & 0xFFFUL) ||
            !p_find_get_task_by_vpid || !p_get_task_mm ||
            !p_access_remote_vm) {
            ksh_strncpy(resp, "ERR: usage shade-copy-tramp <tgid> <dst> <src> <aux>\n",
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
                    static unsigned char pg2[0x1000];
                    int r = p_access_remote_vm(mm, (unsigned long)src, pg,
                                               0x1000, 0);
                    int fx = -9, br = -9, n_adrp = 0, ref_off = 0;
                    int nbr = 0, ncc = 0, w1 = -1, w2 = -1, i;
                    if (r == 0x1000) {
                        uint32_t *dbg = (uint32_t *)pg;
                        pr_info("[kfshade] copy-tramp src words: %08x %08x %08x %08x\n",
                                dbg[0], dbg[1], dbg[2], dbg[3]);
                        fx = ksh_fixup_pcrel(pg, (unsigned long)src,
                                             (unsigned long)dst,
                                             &n_adrp, &ref_off);
                    }
                    if (fx == 0) {
                        for (i = 0; i < 0x1000; i++)
                            pg2[i] = 0;
                        br = ksh_fixup_branches(pg, (unsigned long)src,
                                                (unsigned long)dst,
                                                pg2, (unsigned long)aux,
                                                &nbr, &ncc);
                        {
                            uint32_t *dbg2 = (uint32_t *)pg;
                            pr_info("[kfshade] copy-tramp post words: %08x %08x nbr=%d ncc=%d\n",
                                    dbg2[0], dbg2[1], nbr, ncc);
                        }
                    }
                    if (fx == 0 && br == 0) {
                        int fl1 = -99, fl2 = -99;
                        w1 = p_access_remote_vm(mm, (unsigned long)dst,
                                                pg, 0x1000,
                                                KSH_FOLL_WRITE |
                                                KSH_FOLL_TOUCH |
                                                KSH_FOLL_FORCE);
                        w2 = p_access_remote_vm(mm, (unsigned long)aux,
                                                pg2, 0x1000,
                                                KSH_FOLL_WRITE |
                                                KSH_FOLL_TOUCH |
                                                KSH_FOLL_FORCE);
                        if (w1 == 0x1000)
                            fl1 = ksh_flush_icache(mm, (unsigned long)dst,
                                                   (unsigned long)dst + 0x1000);
                        if (w2 == 0x1000)
                            fl2 = ksh_flush_icache(mm, (unsigned long)aux,
                                                   (unsigned long)aux + 0x1000);
                        pr_info("[kfshade] copy-tramp tgid=%ld flush1=%d flush2=%d\n",
                                tgid, fl1, fl2);
                    }
                    if (p_mmput)
                        p_mmput(mm);
                    if (r != 0x1000) {
                        ksh_strncpy(resp, "ERR: copy failed\n",
                                    sizeof(resp));
                    } else if (fx == -1) {
                        ksh_strncpy(resp, "ERR: refuse ADR/literal (Q too far)\n",
                                    sizeof(resp));
                    } else if (fx == -2) {
                        ksh_strncpy(resp, "ERR: refuse ADRP out of range\n",
                                    sizeof(resp));
                    } else if (br == -2) {
                        ksh_strncpy(resp, "ERR: tramp no room/range\n",
                                    sizeof(resp));
                    } else if (w1 != 0x1000 || w2 != 0x1000) {
                        ksh_strncpy(resp, "ERR: tramp write failed\n",
                                    sizeof(resp));
                    } else {
                        char ab[32], bb[32], cb[32];
                        ksh_strncpy(resp, "OK: tramp copied (",
                                    sizeof(resp));
                        ksh_utoa_hex((uint64_t)n_adrp, ab);
                        ksh_utoa_hex((uint64_t)nbr, bb);
                        ksh_utoa_hex((uint64_t)ncc, cb);
                        ksh_strncat(resp, ab, sizeof(resp));
                        ksh_strncat(resp, " adrp, ", sizeof(resp));
                        ksh_strncat(resp, bb, sizeof(resp));
                        ksh_strncat(resp, " br, ", sizeof(resp));
                        ksh_strncat(resp, cb, sizeof(resp));
                        ksh_strncat(resp, " cc)\n", sizeof(resp));
                    }
                    pr_info("[kfshade] copy-tramp tgid=%ld r=%d fx=%d br=%d adrp=%d nbr=%d ncc=%d w=%d/%d\n",
                            tgid, r, fx, br, n_adrp, nbr, ncc, w1, w2);
                }
                if (p_put_task_struct)
                    p_put_task_struct(task);
            }
        }
    } else if (!ksh_strncmp(args, "shade-stat", 10)) {
        int i, n = 0;
        ksh_strncpy(resp, "SHADES:\n", sizeof(resp));
        for (i = 0; i < KSH_MAX_SLOTS; i++) {
            if (g_slots[i].active) {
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
                ksh_strncat(resp, "\n", sizeof(resp));
                /* dmesg mirror: readable even if the CTL reply is lost */
                pr_info("[kfshade] stat slot=%d tgid=%d page=0x%llx exec=0x%llx hits=%llu\n",
                        i, (int)g_slots[i].tgid,
                        (unsigned long long)g_slots[i].target_page,
                        (unsigned long long)g_slots[i].alias_va,
                        (unsigned long long)g_slots[i].hits);
                n++;
            }
        }
        if (!n)
            ksh_strncat(resp, "(none)\n", sizeof(resp));
    } else {
        ksh_strncpy(resp, "ERR: unknown command (shade-arm/shade-unarm/shade-stat)\n",
                    sizeof(resp));
    }
send: {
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

static long kfshade_init(const char *args, const char *event, void *__user r)
{
    (void)args;
    (void)event;
    (void)r;
    p_task_pid_nr_ns =
        (typeof(p_task_pid_nr_ns))kallsyms_lookup_name("__task_pid_nr_ns");
    p_find_get_task_by_vpid =
        (typeof(p_find_get_task_by_vpid))kallsyms_lookup_name("find_get_task_by_vpid");
    p_put_task_struct =
        (typeof(p_put_task_struct))kallsyms_lookup_name("put_task_struct");
    p_get_task_mm =
        (typeof(p_get_task_mm))kallsyms_lookup_name("get_task_mm");
    p_mmput = (typeof(p_mmput))kallsyms_lookup_name("mmput");
    p_access_remote_vm =
        (typeof(p_access_remote_vm))kallsyms_lookup_name("access_remote_vm");
    p_probe_kernel_read =
        (typeof(p_probe_kernel_read))kallsyms_lookup_name("probe_kernel_read");
    p_find_vma = (typeof(p_find_vma))kallsyms_lookup_name("find_vma");
    p_rb_erase = (typeof(p_rb_erase))kallsyms_lookup_name("rb_erase");
    p_kthread_create_on_node =
        (typeof(p_kthread_create_on_node))kallsyms_lookup_name("kthread_create_on_node");
    p_wake_up_process =
        (typeof(p_wake_up_process))kallsyms_lookup_name("wake_up_process");
    p_kthread_stop =
        (typeof(p_kthread_stop))kallsyms_lookup_name("kthread_stop");
    p_use_mm_k = (typeof(p_use_mm_k))kallsyms_lookup_name("use_mm");
    p_unuse_mm_k = (typeof(p_unuse_mm_k))kallsyms_lookup_name("unuse_mm");
    p_schedule = (typeof(p_schedule))kallsyms_lookup_name("schedule");
    p_vm_mmap = (typeof(p_vm_mmap))kallsyms_lookup_name("vm_mmap");
    p_flush_icache_range =
        (typeof(p_flush_icache_range))kallsyms_lookup_name("flush_icache_range");
    pr_info("[kfshade] resolve try flush_icache_range=%p\n",
            p_flush_icache_range);
    if (!p_flush_icache_range)
        p_flush_icache_range = (typeof(p_flush_icache_range))
            kallsyms_lookup_name("flush_icache_user_range");
    pr_info("[kfshade] resolve try flush_icache_user_range=%p\n",
            p_flush_icache_range);
    if (!p_flush_icache_range)
        p_flush_icache_range = (typeof(p_flush_icache_range))
            kallsyms_lookup_name("__flush_icache_range");
    pr_info("[kfshade] resolve try __flush_icache_range=%p\n",
            p_flush_icache_range);
    p_apply_to_page_range =
        (typeof(p_apply_to_page_range))kallsyms_lookup_name("apply_to_page_range");
    p_do_mem_abort_addr = (void *)kallsyms_lookup_name("do_mem_abort");
    pr_info("[kfshade] 0.1.0 init: pidns=%p find=%p mm=%p arm=%p findvma=%p apr=%p rberase=%p abort=%p\n",
            p_task_pid_nr_ns, p_find_get_task_by_vpid, p_get_task_mm,
            p_access_remote_vm, p_find_vma, p_apply_to_page_range,
            p_rb_erase, p_do_mem_abort_addr);
    if (!p_task_pid_nr_ns || !p_find_get_task_by_vpid || !p_get_task_mm ||
        !p_access_remote_vm || !p_find_vma || !p_apply_to_page_range ||
        !p_rb_erase || !p_do_mem_abort_addr) {
        pr_info("[kfshade] missing symbols, shading unavailable\n");
        return -1;
    }
    pr_info("[kfshade] ready (fault redirect + PTE split-view)\n");
    return 0;
}

static long kfshade_exit(void *__user reserved)
{
    int i;
    (void)reserved;
    /* Best-effort restore of all slots (per-slot pid-reuse guards
     * inside ksh_unarm). */
    for (i = 0; i < KSH_MAX_SLOTS; i++) {
        if (g_slots[i].active) {
            char dummy[64];
            ksh_unarm(g_slots[i].target_page, dummy, sizeof(dummy));
        }
    }
    if (ksh_hook_installed) {
        hook_unwrap(p_do_mem_abort_addr, (void *)ksh_before_abort,
                    (void *)ksh_after_abort);
        ksh_hook_installed = 0;
    }
    g_dbg_tgid = 0;
    pr_info("[kfshade] unloaded, shades cleared\n");
    return 0;
}

KPM_INIT(kfshade_init);
KPM_CTL0(kfshade_control0);
KPM_EXIT(kfshade_exit);
