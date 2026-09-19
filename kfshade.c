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
    int neg = 0;
    while (*s == ' ') s++;
    if (*s == '-') { neg = 1; s++; }
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return neg ? -v : v;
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
static void *(*p_find_vma)(void *mm, unsigned long addr) = 0;
static void (*p_rb_erase)(void *node, void *root) = 0;
static int (*p_apply_to_page_range)(void *mm, unsigned long addr,
                                    unsigned long size,
                                    int (*fn)(void *pte, unsigned long token,
                                              unsigned long addr, void *data),
                                    void *data) = 0;
static void *p_do_mem_abort_addr = 0;
#define KSH_FOLL_WRITE 0x01u
#define KSH_FOLL_FORCE 0x10u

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
    if (!regs)
        return;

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
    /* Hide Q's VMA (PTEs stay; page becomes unreclaimable = resident). */
    if (ksh_hide_vma(mm, q_page)) {
        pr_info("[kfshade] hide-vma failed for 0x%lx\n", q_page);
        goto fail;
    }
    /* Flip Q executable in place (clear UXN only; PFN/perms untouched).
     * SELinux execmem checks live on the mmap/mprotect path, not on
     * PTE faults, so this stays silent. */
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
        long tgid = ksh_strtol(p);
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
    p_find_vma = (typeof(p_find_vma))kallsyms_lookup_name("find_vma");
    p_rb_erase = (typeof(p_rb_erase))kallsyms_lookup_name("rb_erase");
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
