/* kfmile.c — milestone bisection probe for the shade-arm el1_da panic.
 *
 * Performs the exact primitives kfshade's arm uses, ONE AT A TIME, with
 * loud BEFORE/AFTER printks. If the phone panics, pstore shows the last
 * milestone WITHOUT its completion line => that primitive faulted.
 * Usage: raw CTL "probe <pid> <user_va_hex>" (any present user page).
 * Read-only except step 4 (writes back the identical PTE word: tests the
 * write path with zero semantic change) and step 6 (hook+unhook).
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

KPM_NAME("kfmile");
KPM_VERSION("0.1.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("kfrida");
KPM_DESCRIPTION("shade-arm bisection probe");

static int ksh_strlen(const char *s)
{
    int n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static void ksh_strncpy(char *d, const char *s, int n)
{
    int i = 0;
    if (!d || !s || n <= 0) return;
    while (i < n - 1 && s[i]) { d[i] = s[i]; i++; }
    d[i] = '\0';
}
static long ksh_strtol(const char *s)
{
    long v = 0;
    int neg = 0, ndig = 0;
    while (*s == ' ') s++;
    if (*s == '-') { neg = 1; s++; }
    while (*s >= '0' && *s <= '9' && ndig < 18) { v = v * 10 + (*s - '0'); s++; ndig++; }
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
static int ksh_is_err(const void *p)
{
    return (unsigned long)p >= (unsigned long)-4095L;
}

static void *(*p_find_get_task_by_vpid)(int nr) = 0;
static void (*p_put_task_struct)(void *task) = 0;
static void *(*p_get_task_mm)(void *task) = 0;
static void (*p_mmput)(void *mm) = 0;
static int (*p_apply_to_page_range)(void *mm, unsigned long addr,
                                    unsigned long size,
                                    int (*fn)(void *pte, unsigned long token,
                                              unsigned long addr, void *data),
                                    void *data) = 0;
static void *p_do_mem_abort_addr = 0;

struct mile_pte_op {
    int mode;
    uint64_t *out_val;
    uint64_t write_val;
};
/* NOTE: Samsung 4.19 passes FOUR args (pte, pgtable_token, addr, data) —
 * mainline-3-arg prototype misaligns everything after pte and faults.
 * Proven by an el1_da panic (PAN fault on userspace VA as ctx). */
static int mile_pte_cb(void *pte, unsigned long token, unsigned long addr,
                       void *data)
{
    struct mile_pte_op *ctx = (struct mile_pte_op *)data;
    uint64_t *p = (uint64_t *)pte;
    (void)token;
    (void)addr;
    if (ctx->out_val)
        *ctx->out_val = *p;
    if (ctx->mode == 1)
        *p = ctx->write_val;
    return 0;
}
static void mile_after(hook_fargs6_t *a, void *u)
{
    (void)a;
    (void)u;
}
static void mile_before(hook_fargs6_t *a, void *u)
{
    (void)a;
    (void)u;
}

static long kfmile_control0(const char *args, char *__user out_msg,
                            int outlen)
{
    char resp[256];
    ksh_strncpy(resp, "", sizeof(resp));
    if (!args || !*args) {
        ksh_strncpy(resp, "ERR: empty\n", sizeof(resp));
        goto send;
    }
    /* probe <pid> <va> */
    if (args[0] == 'p' && args[1] == 'r' && args[2] == 'o' &&
        args[3] == 'b' && args[4] == 'e' && args[5] == ' ') {
        const char *p = args + 6;
        long pid = ksh_strtol(p);
        uint64_t va;
        void *task = 0, *mm = 0;
        uint64_t pte = 0;
        struct mile_pte_op op;
        hook_err_t herr;
        while (*p && *p != ' ') p++;
        if (*p == ' ') p++;
        va = ksh_strtoull_hex(p);
        if (pid <= 0 || !va) {
            ksh_strncpy(resp, "ERR: usage probe <pid> <va>\n", sizeof(resp));
            goto send;
        }
        pr_info("[kfmile] M1 find task %ld BEGIN\n", pid);
        task = p_find_get_task_by_vpid ? p_find_get_task_by_vpid((int)pid) : 0;
        pr_info("[kfmile] M1 find task END task=%p\n", task);
        if (!task || ksh_is_err(task)) {
            ksh_strncpy(resp, "ERR: no task\n", sizeof(resp));
            goto send;
        }
        pr_info("[kfmile] M2 get mm BEGIN\n");
        mm = p_get_task_mm ? p_get_task_mm(task) : 0;
        pr_info("[kfmile] M2 get mm END mm=%p\n", mm);
        if (!mm || ksh_is_err(mm)) {
            if (p_put_task_struct)
                p_put_task_struct(task);
            ksh_strncpy(resp, "ERR: no mm\n", sizeof(resp));
            goto send;
        }
        pr_info("[kfmile] M3 pte READ BEGIN va=0x%llx\n",
                (unsigned long long)va);
        op.mode = 0;
        op.out_val = &pte;
        op.write_val = 0;
        if (!p_apply_to_page_range) {
            pr_info("[kfmile] M3 SKIP (no apr)\n");
        } else {
            int rc = p_apply_to_page_range(mm, va & ~0xFFFUL, 0x1000,
                                           mile_pte_cb, &op);
            pr_info("[kfmile] M3 pte READ END rc=%d pte=0x%llx\n", rc,
                    (unsigned long long)pte);
        }
        pr_info("[kfmile] M4 pte WRITE-SAME BEGIN\n");
        op.mode = 1;
        op.out_val = 0;
        op.write_val = pte;
        if (p_apply_to_page_range) {
            int rc = p_apply_to_page_range(mm, va & ~0xFFFUL, 0x1000,
                                           mile_pte_cb, &op);
            pr_info("[kfmile] M4 pte WRITE-SAME END rc=%d\n", rc);
        }
        pr_info("[kfmile] M5 tlb flush BEGIN\n");
        __asm__ volatile("dsb ishst\n\t"
                         "tlbi vmalle1is\n\t"
                         "dsb ish\n\t"
                         "isb\n\t" ::: "memory");
        pr_info("[kfmile] M5 tlb flush END\n");
        pr_info("[kfmile] M6 hook do_mem_abort BEGIN\n");
        herr = hook_wrap(p_do_mem_abort_addr, 3, (void *)mile_before,
                         (void *)mile_after, 0);
        pr_info("[kfmile] M6 hook END err=%d\n", (int)herr);
        if (!herr) {
            pr_info("[kfmile] M7 unhook BEGIN\n");
            hook_unwrap(p_do_mem_abort_addr, (void *)mile_before,
                        (void *)mile_after);
            pr_info("[kfmile] M7 unhook END\n");
        }
        /* M8-M10: mirror ksh_arm's remaining sequence (hole walk, alias
         * write, UXN write + instant rollback). */
        {
            unsigned long base = va & ~0xFFFUL, a, hole = 0;
            unsigned long probes = 0;
            uint64_t tpte = 0;
            void *(*p_find_vma)(void *mm, unsigned long addr) = 0;
            pr_info("[kfmile] M8 hole walk BEGIN near=0x%llx\n",
                    (unsigned long long)base);
            p_find_vma = (typeof(p_find_vma))kallsyms_lookup_name("find_vma");
            pr_info("[kfmile] M8 find_vma=%p\n", p_find_vma);
            if (p_find_vma) {
                for (a = base; a < base + (64UL << 20) && probes < 2048;) {
                    void *vma = p_find_vma(mm, a);
                    unsigned long vs = 0;
                    probes++;
                    if (vma && !ksh_is_err(vma))
                        vs = *(unsigned long *)vma; /* vm_start first */
                    if (!vma || ksh_is_err(vma) || a + 0x1000 <= vs) {
                        hole = a;
                        break;
                    }
                    a += 0x1000;
                }
            }
            pr_info("[kfmile] M8 hole walk END hole=0x%lx probes=%lu\n",
                    hole, probes);
            /* M9: alias-region PTE probe (read-only census, no write). */
            if (hole) {
                uint64_t hpte = 0;
                struct mile_pte_op hop;
                pr_info("[kfmile] M9 alias probe BEGIN\n");
                hop.mode = 0;
                hop.out_val = &hpte;
                hop.write_val = 0;
                if (p_apply_to_page_range)
                    p_apply_to_page_range(mm, hole, 0x1000, mile_pte_cb,
                                          &hop);
                pr_info("[kfmile] M9 alias probe END pte=0x%llx\n",
                        (unsigned long long)hpte);
                /* M11: alias WRITE lifecycle (the one op never fenced):
                 * write target's PTE word at hole, read back, clear,
                 * flush. If this faults, shade-arm's alias install is
                 * the panic. */
                if (!(hpte & 1UL)) {
                    struct mile_pte_op wop;
                    uint64_t back = 0;
                    pr_info("[kfmile] M11 alias WRITE BEGIN\n");
                    wop.mode = 1;
                    wop.out_val = 0;
                    wop.write_val = tpte;
                    if (p_apply_to_page_range)
                        p_apply_to_page_range(mm, hole, 0x1000, mile_pte_cb,
                                              &wop);
                    __asm__ volatile("dsb ishst\n\t"
                                     "tlbi vmalle1is\n\t"
                                     "dsb ish\n\t"
                                     "isb\n\t" ::: "memory");
                    wop.mode = 0;
                    wop.out_val = &back;
                    if (p_apply_to_page_range)
                        p_apply_to_page_range(mm, hole, 0x1000, mile_pte_cb,
                                              &wop);
                    pr_info("[kfmile] M11 alias WRITE readback=0x%llx\n",
                            (unsigned long long)back);
                    wop.mode = 1;
                    wop.write_val = 0;
                    if (p_apply_to_page_range)
                        p_apply_to_page_range(mm, hole, 0x1000, mile_pte_cb,
                                              &wop);
                    __asm__ volatile("dsb ishst\n\t"
                                     "tlbi vmalle1is\n\t"
                                     "dsb ish\n\t"
                                     "isb\n\t" ::: "memory");
                    pr_info("[kfmile] M11 alias cleared END\n");
                }
            }
            /* M10: UXN flip + instant rollback on the TARGET page
             * (proves the exact faulting op safely; window is microseconds,
             * target sleeps 2s between executions). */
            {
                struct mile_pte_op top;
                pr_info("[kfmile] M10 UXN flip BEGIN\n");
                top.mode = 0;
                top.out_val = &tpte;
                top.write_val = 0;
                if (p_apply_to_page_range)
                    p_apply_to_page_range(mm, base, 0x1000, mile_pte_cb,
                                          &top);
                if (tpte & 1UL) {
                    top.mode = 1;
                    top.out_val = 0;
                    top.write_val = tpte | (1UL << 54);
                    if (p_apply_to_page_range)
                        p_apply_to_page_range(mm, base, 0x1000, mile_pte_cb,
                                              &top);
                    __asm__ volatile("dsb ishst\n\t"
                                     "tlbi vmalle1is\n\t"
                                     "dsb ish\n\t"
                                     "isb\n\t" ::: "memory");
                    top.write_val = tpte; /* rollback immediately */
                    if (p_apply_to_page_range)
                        p_apply_to_page_range(mm, base, 0x1000, mile_pte_cb,
                                              &top);
                    __asm__ volatile("dsb ishst\n\t"
                                     "tlbi vmalle1is\n\t"
                                     "dsb ish\n\t"
                                     "isb\n\t" ::: "memory");
                }
                pr_info("[kfmile] M10 UXN flip END rolled back\n");
            }
        }
        if (p_mmput)
            p_mmput(mm);
        if (p_put_task_struct)
            p_put_task_struct(task);
        ksh_strncpy(resp, "OK: probe complete (see dmesg M1-M7)\n",
                    sizeof(resp));
    } else {
        ksh_strncpy(resp, "ERR: unknown (probe)\n", sizeof(resp));
    }
send: {
        /* Guard like kfrida/kfshade: never fail the command on a bad
         * reply path (outlen==0 would make len negative below). */
        if (out_msg && outlen > 0) {
            int len = ksh_strlen(resp);
            if (len >= outlen)
                len = outlen - 1;
            compat_copy_to_user(out_msg, resp, len + 1);
        }
        return 0;
    }
}

static long kfmile_init(const char *args, const char *event, void *__user r)
{
    (void)args;
    (void)event;
    (void)r;
    p_find_get_task_by_vpid =
        (typeof(p_find_get_task_by_vpid))kallsyms_lookup_name("find_get_task_by_vpid");
    p_put_task_struct =
        (typeof(p_put_task_struct))kallsyms_lookup_name("put_task_struct");
    p_get_task_mm =
        (typeof(p_get_task_mm))kallsyms_lookup_name("get_task_mm");
    p_mmput = (typeof(p_mmput))kallsyms_lookup_name("mmput");
    p_apply_to_page_range =
        (typeof(p_apply_to_page_range))kallsyms_lookup_name("apply_to_page_range");
    p_do_mem_abort_addr = (void *)kallsyms_lookup_name("do_mem_abort");
    pr_info("[kfmile] init: find=%p mm=%p apr=%p abort=%p\n",
            p_find_get_task_by_vpid, p_get_task_mm, p_apply_to_page_range,
            p_do_mem_abort_addr);
    return 0;
}

static long kfmile_exit(void *__user reserved)
{
    (void)reserved;
    pr_info("[kfmile] unloaded\n");
    return 0;
}

KPM_INIT(kfmile_init);
KPM_CTL0(kfmile_control0);
KPM_EXIT(kfmile_exit);
