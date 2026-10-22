/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <kallsyms.h>
#include <asm/current.h>
#include <stddef.h>
#include <stdint.h>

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

static void (*kp_put_raw)(void *task);
static int kp_usage_offset = -1;
static int kp_task_compat_ready;

struct kp_task_symbol_ctx {
    const char *name;
    unsigned long addr;
    unsigned int seen;
};

static int kp_name_equal(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static int kp_task_symbol_cb(void *data, const char *name,
                             struct module *module, unsigned long addr)
{
    struct kp_task_symbol_ctx *ctx = data;
    (void)module;
    if (name)
        ctx->seen++;
    if (name && addr && kp_name_equal(name, ctx->name)) {
        ctx->addr = addr;
        return 1;
    }
    return 0;
}

int kp_task_compat_init(long (*probe_read)(void *dst, const void *src,
                                          unsigned long size));
void kp_put_task_struct(void *task);

static int kp_task_comm_valid(const char *comm)
{
    int i;
    for (i = 0; i < 16; i++) {
        unsigned char c = (unsigned char)comm[i];
        if (!c)
            return 1;
        if (c < 0x20 || c > 0x7e)
            return 0;
    }
    return 1;
}

int kp_task_compat_init(long (*probe_read)(void *dst, const void *src,
                                         unsigned long size))
{
    int *usage;
    int before, after;
    unsigned long raw_addr;
    unsigned long stack_ptr;
    char comm[16] = {0};
    const char *comm_ptr;
    void *task = current;
    if (kp_task_compat_ready)
        return 0;
    kp_put_raw = (typeof(kp_put_raw))kallsyms_lookup_name("__put_task_struct");
    if (!kp_put_raw) {
        struct kp_task_symbol_ctx ctx = {
            .name = "__put_task_struct",
            .addr = 0,
            .seen = 0,
        };
        int (*on_each)(int (*)(void *, const char *, struct module *,
                               unsigned long), void *) =
            (typeof(on_each))kallsyms_lookup_name("kallsyms_on_each_symbol");
        pr_info("[kp_task_compat] lookup put=%px on_each=%px\n",
                (void *)kp_put_raw, (void *)on_each);
        if (on_each) {
            on_each(kp_task_symbol_cb, &ctx);
            pr_info("[kp_task_compat] symbol walk seen=%u addr=%px\n",
                    ctx.seen, (void *)ctx.addr);
            kp_put_raw = (typeof(kp_put_raw))ctx.addr;
        }
    }
    raw_addr = (unsigned long)kp_put_raw;
    pr_info("[kp_task_compat] pointers raw=%px probe=%px\n",
            (void *)raw_addr, (void *)probe_read);
    if (!kp_put_raw || !probe_read)
        goto fail;
    if (task_struct_offset.stack_offset <= 0 ||
        task_struct_offset.comm_offset <= 0 ||
        task_struct_offset.stack_offset >= task_struct_offset.comm_offset)
        goto fail;
    kp_usage_offset = task_struct_offset.stack_offset + 8;
    {
        int rc = probe_read(&stack_ptr,
                            (char *)task + task_struct_offset.stack_offset,
                            sizeof(stack_ptr));
        pr_info("[kp_task_compat] stack rc=%d ptr=%lx\n", rc, stack_ptr);
        if (rc != 0 || !stack_ptr || (stack_ptr & 7) ||
            stack_ptr < 0xffff000000000000UL)
            goto fail;
    }
    comm_ptr = (const char *)((char *)task + task_struct_offset.comm_offset);
    {
        int rc = probe_read(comm, comm_ptr, sizeof(comm));
        pr_info("[kp_task_compat] comm rc=%d c0=%02x c1=%02x\n", rc,
                (unsigned char)comm[0], (unsigned char)comm[1]);
        if (rc != 0 || !kp_task_comm_valid(comm))
            goto fail;
    }
    usage = (int *)((char *)task + kp_usage_offset);
    {
        int rc = probe_read(&before, usage, sizeof(before));
        pr_info("[kp_task_compat] usage rc=%d value=%d\n", rc, before);
        if (rc != 0 || before <= 0 || before > 0x1000)
            goto fail;
    }
    pr_info("[kp_task_compat] probe raw=%px stack=%d usage_off=%d comm0=%02x usage=%d\n",
            (void *)raw_addr, task_struct_offset.stack_offset, kp_usage_offset,
            (unsigned char)comm[0], before);
    __atomic_add_fetch(usage, 1, __ATOMIC_RELAXED);
    after = __atomic_sub_fetch(usage, 1, __ATOMIC_RELAXED);
    if (after != before)
        goto fail;
    kp_task_compat_ready = 1;
    pr_info("[kp_task_compat] ready stack=%d usage=%d current=%d put=%px\n",
            task_struct_offset.stack_offset, kp_usage_offset, before,
            kp_put_raw);
    return 0;
fail:
    kp_put_raw = 0;
    kp_usage_offset = -1;
    pr_info("[kp_task_compat] unavailable stack=%d comm=%d raw=%px put=%px\n",
            task_struct_offset.stack_offset, task_struct_offset.comm_offset,
            (void *)raw_addr, (void *)kp_put_raw);
    return -1;
}

void kp_put_task_struct(void *task)
{
    int *usage;
    if (!task || !kp_put_raw || !kp_task_compat_ready)
        return;
    usage = (int *)((char *)task + kp_usage_offset);
    if (__atomic_sub_fetch(usage, 1, __ATOMIC_ACQ_REL) == 0)
        kp_put_raw(task);
}
