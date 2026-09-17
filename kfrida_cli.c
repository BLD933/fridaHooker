/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * kFrida CLI: Userspace controller for kernel-level Frida instrumentation
 *
 * Provides Frida-like interface to instrument, intercept, and modify userspace
 * processes from the kernel level via KernelPatch KPM.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
#include <stdbool.h>
#include <stdint.h>
#include <signal.h>
#include <elf.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>

#ifndef __NR_supercall
#define __NR_supercall 45
#endif

#define SUPERCALL_KPM_LOAD 0x1020
#define SUPERCALL_KPM_UNLOAD 0x1021
#define SUPERCALL_KPM_CONTROL 0x1022
#define SUPERCALL_KPM_LIST 0x1031
#define DEFAULT_SUPERKEY "su"
#define MODULE_NAME "kfrida"

static volatile int g_running = 1;

static void sig_handler(int sig)
{
    (void)sig;
    g_running = 0;
}

static inline long encode_kpm_cmd(long cmd)
{
    uint32_t version_code = (0 << 16) + (10 << 8) + 6;
    return ((long)version_code << 32) | (0x1158L << 16) | (cmd & 0xFFFF);
}

static long send_kpm_control(const char *superkey, const char *mod_name, const char *ctl_args, char *out_buf, long out_len)
{
    long cmd = encode_kpm_cmd(SUPERCALL_KPM_CONTROL);
    long ret = syscall(__NR_supercall, superkey, cmd, mod_name, ctl_args, out_buf, out_len);
    return ret;
}

static void print_modules(int pid); /* forward decl for helpers section */

/* =========================================================================
 * Frida-style function-hook address resolver (host + on-device compatible)
 *
 * Resolution flow for "module!symbol":
 *   1. Scan /proc/<pid>/maps, take the FIRST executable (perms contains 'x')
 *      mapping whose pathname contains the module substring.
 *      base (load bias) is derived via PT_LOAD program headers:
 *      find the LOAD with page-aligned p_offset == the mapping's file
 *      offset and matching X permission, then
 *      bias = map_start - ALIGN_DOWN(p_vaddr, 4K).
 *      ("start - file_offset" is WRONG for PIE/ET_DYN where p_vaddr !=
 *      p_offset, e.g. NDK PIE code LOAD p_offset=0x990/p_vaddr=0x4990 —
 *      off by 0x4000. Fallback to start - offset if no LOAD matches.)
 *   2. Open that pathname as ELF64, walk section headers for SHT_SYMTAB /
 *      SHT_DYNSYM, linear-search the linked strtab for the symbol name,
 *      take st_value (st_size is read but unused).
 *   3. absolute = base + st_value (ET_DYN/PIE case).
 *
 * For "module+0xOff": absolute = base + user_offset (same base derivation).
 * For "0x...":        absolute used directly, no maps/ELF lookup.
 *
 * LIMITATIONS (documented):
 *   - 64-bit ELF only (Elf64 headers); 32-bit targets unsupported.
 *   - Requires ELF section headers (.symtab/.dynsym + linked strtab).
 *     Stripped binaries with shoff==0 / shnum==0 are rejected: walking
 *     DT_HASH / GNU_HASH via PT_DYNAMIC without section headers is NOT
 *     implemented (would need base-relative DT_SYMTAB/DT_STRTAB plus
 *     bloom-filter/hash-chain traversal).
 *   - ET_EXEC (non-PIE) binaries carry absolute st_value already; the
 *     base + st_value formula applies to ET_DYN/PIE (the modern default).
 *     For ET_EXEC we return st_value directly.
 *   - Symbols must be present in .symtab or .dynsym; versioned symbols
 *     (e.g. "open@GLIBC_2.17") match only on exact string compare.
 *   - UNDEF entries (st_shndx == SHN_UNDEF) are skipped.
 * ========================================================================= */

/* Compute an ELF's load bias from a /proc maps line via PT_LOAD headers.
 * Correct where "start - file_offset" is not: for PIE/ET_DYN the kernel
 * maps each LOAD at page granularity, so an r-x mapping's file offset is
 * ALIGN_DOWN(p_offset) and its start is bias + ALIGN_DOWN(p_vaddr) —
 * p_vaddr != p_offset in general (e.g. NDK PIE: p_offset=0x990,
 * p_vaddr=0x4990). Matching the maps line against the LOAD with the same
 * page-aligned file offset and X-permission gives
 * bias = map_start - ALIGN_DOWN(p_vaddr).
 * Falls back to start - file_offset when no LOAD matches. */
static int elf_find_bias(const char *elf_path,
                         unsigned long long map_start,
                         unsigned long long map_offset, int map_has_x,
                         unsigned long long *bias_out)
{
    int fd;
    struct stat sb;
    void *map = MAP_FAILED;
    unsigned char *base;
    Elf64_Ehdr *eh;
    Elf64_Phdr *phdrs;
    unsigned int i;

    fd = open(elf_path, O_RDONLY);
    if (fd < 0)
        return -1;
    if (fstat(fd, &sb) != 0 || sb.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        close(fd);
        return -1;
    }
    map = mmap(NULL, (size_t)sb.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED)
        return -1;
    base = (unsigned char *)map;

    eh = (Elf64_Ehdr *)base;
    /* Overflow-safe program-header bounds (see elf_lookup_symbol). */
    {
        unsigned long long fsize = (unsigned long long)sb.st_size;
        unsigned long long ph_table_size =
            (unsigned long long)eh->e_phnum * sizeof(Elf64_Phdr);
        if (eh->e_ident[EI_MAG0] != ELFMAG0 || eh->e_ident[EI_MAG1] != ELFMAG1 ||
            eh->e_ident[EI_MAG2] != ELFMAG2 || eh->e_ident[EI_MAG3] != ELFMAG3 ||
            eh->e_ident[EI_CLASS] != ELFCLASS64 ||
            eh->e_phoff == 0 || eh->e_phnum == 0 ||
            eh->e_phoff > fsize || ph_table_size > fsize - eh->e_phoff ||
            eh->e_phoff + ph_table_size < eh->e_phoff) {
            munmap(map, (size_t)sb.st_size);
            return -1;
        }
    }
    phdrs = (Elf64_Phdr *)(base + eh->e_phoff);

    for (i = 0; i < eh->e_phnum; i++) {
        Elf64_Phdr *ph = &phdrs[i];
        int ph_x;
        if (ph->p_type != PT_LOAD)
            continue;
        ph_x = (ph->p_flags & PF_X) != 0;
        if ((ph->p_offset & ~0xFFFULL) != (map_offset & ~0xFFFULL))
            continue;
        if (ph_x != map_has_x)
            continue;
        if (bias_out)
            *bias_out = map_start - (ph->p_vaddr & ~0xFFFULL);
        munmap(map, (size_t)sb.st_size);
        return 0;
    }

    munmap(map, (size_t)sb.st_size);
    return -1;
}

/* True if stval lies inside some PT_LOAD segment (sanity check that a
 * resolved symbol/file-offset actually maps into the module). */
static int elf_addr_in_load(const char *elf_path, unsigned long long stval)
{
    int fd;
    struct stat sb;
    void *map = MAP_FAILED;
    unsigned char *base;
    Elf64_Ehdr *eh;
    Elf64_Phdr *phdrs;
    unsigned int i;
    int found = 0;

    fd = open(elf_path, O_RDONLY);
    if (fd < 0)
        return 0;
    if (fstat(fd, &sb) != 0 || sb.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        close(fd);
        return 0;
    }
    map = mmap(NULL, (size_t)sb.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED)
        return 0;
    base = (unsigned char *)map;

    eh = (Elf64_Ehdr *)base;
    /* Overflow-safe program-header bounds (see elf_lookup_symbol). */
    {
        unsigned long long fsize = (unsigned long long)sb.st_size;
        unsigned long long ph_table_size =
            (unsigned long long)eh->e_phnum * sizeof(Elf64_Phdr);
        if (eh->e_ident[EI_MAG0] != ELFMAG0 || eh->e_ident[EI_MAG1] != ELFMAG1 ||
            eh->e_ident[EI_MAG2] != ELFMAG2 || eh->e_ident[EI_MAG3] != ELFMAG3 ||
            eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_phoff == 0 ||
            eh->e_phnum == 0 ||
            eh->e_phoff > fsize || ph_table_size > fsize - eh->e_phoff ||
            eh->e_phoff + ph_table_size < eh->e_phoff) {
            munmap(map, (size_t)sb.st_size);
            return 0;
        }
    }
    phdrs = (Elf64_Phdr *)(base + eh->e_phoff);

    for (i = 0; i < eh->e_phnum; i++) {
        Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type != PT_LOAD)
            continue;
        /* Subtraction form: p_vaddr + p_memsz can wrap on hostile input. */
        if (stval >= ph->p_vaddr && stval - ph->p_vaddr < ph->p_memsz) {
            found = 1;
            break;
        }
    }

    munmap(map, (size_t)sb.st_size);
    return found;
}

/* Find first executable mapping whose pathname contains mod_sub.
 * On success: *base_out = ELF load bias (via PT_LOAD match, fallback
 * start - file_offset), elf_path_out = mapping pathname
 * (with " (deleted)" stripped). */
static int find_module_mapping(int pid, const char *mod_sub,
                               unsigned long long *base_out,
                               char *elf_path_out, size_t elf_path_len)
{
    char maps_path[64];
    FILE *f;
    char line[1024];

    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
    f = fopen(maps_path, "r");
    if (!f) {
        fprintf(stderr, "[-] Cannot open %s: %s\n", maps_path, strerror(errno));
        return -1;
    }

    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        char *end = NULL;
        unsigned long long start, file_off;
        char perms[16] = {0};
        size_t pi = 0;
        size_t k;
        int has_x = 0;
        char *path;

        start = strtoull(p, &end, 16);
        if (end == p || *end != '-')
            continue;
        p = end + 1;
        (void)strtoull(p, &end, 16); /* end address: skipped */
        if (end == p)
            continue;
        p = end;
        while (*p == ' ' || *p == '\t')
            p++;
        while (*p && *p != ' ' && *p != '\t' && pi + 1 < sizeof(perms))
            perms[pi++] = *p++;
        perms[pi] = '\0';
        if (pi == 0)
            continue;
        while (*p == ' ' || *p == '\t')
            p++;
        file_off = strtoull(p, &end, 16);
        if (end == p)
            continue;
        p = end;
        for (k = 0; k < 2; k++) { /* skip dev + inode fields */
            while (*p == ' ' || *p == '\t')
                p++;
            while (*p && *p != ' ' && *p != '\t' && *p != '\n')
                p++;
        }
        while (*p == ' ' || *p == '\t')
            p++;
        {
            size_t L = strlen(p);
            while (L > 0 && (p[L - 1] == '\n' || p[L - 1] == '\r'))
                p[--L] = '\0';
        }
        path = p;
        if (*path == '\0' || *path == '[')
            continue;
        {
            char *del = strstr(path, " (deleted)");
            if (del)
                *del = '\0';
        }
        for (k = 0; perms[k]; k++) {
            if (perms[k] == 'x') {
                has_x = 1;
                break;
            }
        }
        if (!has_x)
            continue;
        if (!strstr(path, mod_sub))
            continue;

        if (base_out) {
            unsigned long long bias = 0;
            /* PT_LOAD-accurate bias; fallback preserves old behavior. */
            {
                char tmppath[512];
                size_t n = strlen(path);
                char *del2 = strstr(path, " (deleted)");
                if (del2)
                    n = (size_t)(del2 - path);
                if (n >= sizeof(tmppath))
                    n = sizeof(tmppath) - 1;
                memcpy(tmppath, path, n);
                tmppath[n] = '\0';
                if (elf_find_bias(tmppath, start, file_off, has_x, &bias) != 0)
                    bias = start - file_off;
            }
            *base_out = bias;
        }
        if (elf_path_out && elf_path_len > 0) {
            size_t n = strlen(path);
            if (n >= elf_path_len)
                n = elf_path_len - 1;
            memcpy(elf_path_out, path, n);
            elf_path_out[n] = '\0';
        }
        fclose(f);
        return 0;
    }

    fclose(f);
    return -1;
}

/* Linear-search SHT_SYMTAB / SHT_DYNSYM via section headers for sym_name.
 * On success: *val_out = st_value. Returns 0 / -1. */
static int elf_lookup_symbol(const char *elf_path, const char *sym_name,
                             unsigned long long *val_out)
{
    int fd;
    struct stat sb;
    void *map = MAP_FAILED;
    unsigned char *base;
    Elf64_Ehdr *eh;
    Elf64_Shdr *shdrs;
    unsigned int i;

    fd = open(elf_path, O_RDONLY);
    if (fd < 0)
        return -1;
    if (fstat(fd, &sb) != 0 || sb.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        close(fd);
        return -1;
    }
    map = mmap(NULL, (size_t)sb.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED)
        return -1;
    base = (unsigned char *)map;

    eh = (Elf64_Ehdr *)base;
    if (eh->e_ident[EI_MAG0] != ELFMAG0 || eh->e_ident[EI_MAG1] != ELFMAG1 ||
        eh->e_ident[EI_MAG2] != ELFMAG2 || eh->e_ident[EI_MAG3] != ELFMAG3 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64) {
        munmap(map, (size_t)sb.st_size);
        return -1;
    }
    /* Stripped / section-less ELF: DT_HASH/GNU_HASH fallback not implemented.
     * Overflow-safe bounds check (subtraction form: e_shoff near UINT64_MAX
     * must not wrap past the size check). */
    {
        unsigned long long fsize = (unsigned long long)sb.st_size;
        unsigned long long sh_table_size =
            (unsigned long long)eh->e_shnum * sizeof(Elf64_Shdr);
        if (eh->e_shoff == 0 || eh->e_shnum == 0 ||
            eh->e_shoff > fsize || sh_table_size > fsize - eh->e_shoff ||
            eh->e_shoff + sh_table_size < eh->e_shoff) {
            munmap(map, (size_t)sb.st_size);
            return -1;
        }
    }
    shdrs = (Elf64_Shdr *)(base + eh->e_shoff);

    for (i = 0; i < eh->e_shnum; i++) {
        Elf64_Shdr *sec = &shdrs[i];
        Elf64_Shdr *strsec;
        Elf64_Sym *syms;
        char *strtab;
        unsigned long long nsyms, j;

        if (sec->sh_type != SHT_SYMTAB && sec->sh_type != SHT_DYNSYM)
            continue;
        if (sec->sh_link >= eh->e_shnum)
            continue;
        strsec = &shdrs[sec->sh_link];
        /* Overflow-safe (same wrap concern as the header check above). */
        if (sec->sh_offset > (unsigned long long)sb.st_size ||
            sec->sh_size > (unsigned long long)sb.st_size - sec->sh_offset)
            continue;
        if (strsec->sh_offset > (unsigned long long)sb.st_size ||
            strsec->sh_size > (unsigned long long)sb.st_size - strsec->sh_offset)
            continue;
        if (sec->sh_size < sizeof(Elf64_Sym) || strsec->sh_size == 0)
            continue;
        syms = (Elf64_Sym *)(base + sec->sh_offset);
        strtab = (char *)(base + strsec->sh_offset);
        nsyms = sec->sh_size / sizeof(Elf64_Sym);
        for (j = 0; j < nsyms; j++) {
            const char *name;
            if (syms[j].st_name >= strsec->sh_size)
                continue;
            if (syms[j].st_shndx == SHN_UNDEF)
                continue;
            name = strtab + syms[j].st_name;
            if (name[0] == '\0')
                continue;
            if (strcmp(name, sym_name) == 0) {
                if (val_out)
                    *val_out = (unsigned long long)syms[j].st_value;
                munmap(map, (size_t)sb.st_size);
                return 0;
            }
        }
    }

    munmap(map, (size_t)sb.st_size);
    return -1;
}

/* True if ELF at path is ET_EXEC (absolute st_value, no base add). */
static int elf_is_exec(const char *elf_path)
{
    int fd;
    struct stat sb;
    void *map = MAP_FAILED;
    Elf64_Ehdr *eh;
    int is_exec = 0;

    fd = open(elf_path, O_RDONLY);
    if (fd < 0)
        return 0;
    if (fstat(fd, &sb) != 0 || sb.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        close(fd);
        return 0;
    }
    map = mmap(NULL, (size_t)sb.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED)
        return 0;
    eh = (Elf64_Ehdr *)map;
    if (eh->e_ident[EI_MAG0] == ELFMAG0 && eh->e_ident[EI_MAG1] == ELFMAG1 &&
        eh->e_ident[EI_MAG2] == ELFMAG2 && eh->e_ident[EI_MAG3] == ELFMAG3 &&
        eh->e_ident[EI_CLASS] == ELFCLASS64 &&
        eh->e_type == ET_EXEC)
        is_exec = 1;
    munmap(map, (size_t)sb.st_size);
    return is_exec;
}

static void print_modules(int pid)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "[-] Cannot open %s: %s\n", path, strerror(errno));
        return;
    }

    printf("[*] Modules loaded in PID %d:\n", pid);
    printf("    %-36s  %-6s  %s\n", "VIRTUAL ADDRESS RANGE", "PERMS", "PATHNAME");
    printf("    ------------------------------------  ------  ---------------------------\n");

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char addr_range[64], perms[16], offset[32], dev[16], inode[32], pathname[256] = "";
        int matched = sscanf(line, "%63s %15s %31s %15s %31s %255[^\n]",
                             addr_range, perms, offset, dev, inode, pathname);
        if (matched >= 6 && pathname[0] != '\0' && pathname[0] != '[') {
            /* Strip " (deleted)" like find_module_mapping() so paths can
             * be copy-pasted into hook-func specs. */
            char *del = strstr(pathname, " (deleted)");
            if (del)
                *del = '\0';
            if (strstr(perms, "x")) { // Executable modules
                printf("    %-36s  %-6s  %s\n", addr_range, perms, pathname);
            }
        }
    }
    fclose(f);
}

static void print_usage(const char *prog)
{
    printf("========================================================================\n");
    printf("              kFrida CLI - Kernel-Level Userspace Frida Engine          \n");
    printf("========================================================================\n\n");
    printf("Usage: %s [-k <superkey>] <command> [args...]\n\n", prog);
    printf("Commands:\n");
    printf("  load <path_to_kpm>         Load kFrida KPM into running kernel\n");
    printf("  unload [name]              Unload KPM from kernel (default: 'kfrida')\n");
    printf("  list                       List all loaded KPM modules\n");
    printf("  attach <pid>               Attach kernel hooks to target process PID/TGID\n");
    printf("  detach                     Detach from target process & unhook all points\n");
    printf("  hook-sc <syscall_nr>       Intercept a system call (e.g. 56=openat on arm64)\n");
    printf("  unhook-sc <syscall_nr>     Unhook a system call\n");
    printf("  hook-hw <hex_vaddr>        Arm EL1 hardware breakpoint at userspace address\n");
    printf("  hook-func <pid> <spec> [nargs]\n");
    printf("                             Resolve func addr & send hook_func (spec below)\n");
    printf("  unhook-func <hex_addr>     Unhook function hook (sends unhook_func)\n");
    printf("  spoof-func <hex_addr> <retval>\n");
    printf("                             Spoof function return value (sends spoof_func)\n");
    printf("  skip-func <hex_addr> <retval>\n");
    printf("                             Skip function body, return value (sends skip_func)\n");
    printf("  list-func                  List active function/hw hooks (sends list_hw)\n");
    printf("  spoof-ret <nr> <retval>    Spoof syscall return value (e.g. anti-debug bypass)\n");
    printf("  skip-call <nr> <retval>    Skip origin syscall execution and return value\n");
    printf("  write-mem <addr> <hex>     Patch userspace memory via kernel (e.g. 0x4000 9090)\n");
    printf("  modules <pid>              Enumerate loaded executable modules in target\n");
    printf("  poll                       Drain and display queued events from ring buffer\n");
    printf("  monitor                    Live monitor event stream from kernel (like Frida)\n");
    printf("  status                     Query active hook and engine status\n");
    printf("\nFunc address spec (for hook-func):\n");
    printf("  <module>!<symbol>          e.g. libc.so!open  (base from /proc/<pid>/maps +\n");
    printf("                             st_value from on-device ELF .symtab/.dynsym)\n");
    printf("  <module>+0x<offset>        e.g. libc.so+0x1234 (base + offset)\n");
    printf("  0x<absolute>               e.g. 0x7f12345678 (used directly)\n");
    printf("\nExamples:\n");
    printf("  %s hook-func 1234 libc.so!open 2\n", prog);
    printf("  %s hook-func 1234 target+0x1234 2\n", prog);
    printf("  %s hook-func 1234 0x7f12345678 2\n", prog);
    printf("  %s unhook-func 0x7f12345678\n", prog);
    printf("  %s spoof-func 0x7f12345678 0\n", prog);
    printf("  %s skip-func 0x7f12345678 0\n", prog);
    printf("  %s list-func\n", prog);
    printf("\nEnvironment:\n");
    printf("  KFRIDA_SUPERKEY            Default superkey (default: 'su')\n");
    printf("========================================================================\n");
}

int main(int argc, char **argv)
{
    const char *superkey = getenv("KFRIDA_SUPERKEY");
    if (!superkey) superkey = DEFAULT_SUPERKEY;
    const char *target_module = MODULE_NAME;

    int arg_offset = 1;
    while (arg_offset < argc) {
        if (!strcmp(argv[arg_offset], "-k") && arg_offset + 1 < argc) {
            superkey = argv[arg_offset + 1];
            arg_offset += 2;
        } else if (!strcmp(argv[arg_offset], "-m") && arg_offset + 1 < argc) {
            target_module = argv[arg_offset + 1];
            arg_offset += 2;
        } else {
            break;
        }
    }

    if (arg_offset >= argc) {
        print_usage(argv[0]);
        return 1;
    }

    const char *cmd = argv[arg_offset];
    char ctl_cmd[512] = {0};

    if (!strcmp(cmd, "load")) {
        if (arg_offset + 1 >= argc) {
            fprintf(stderr, "[-] Error: 'load' requires <path_to_kpm>\n");
            return 1;
        }
        const char *kpm_path = argv[arg_offset + 1];
        printf("[*] Loading KPM module from '%s'...\n", kpm_path);
        long ret = syscall(__NR_supercall, superkey, encode_kpm_cmd(SUPERCALL_KPM_LOAD), kpm_path, NULL, NULL);
        if (ret != 0) {
            fprintf(stderr, "[-] sc_kpm_load failed: %ld (errno=%d: %s)\n", ret, errno, strerror(errno));
            return 1;
        }
        printf("[+] Successfully loaded KPM module '%s'!\n", kpm_path);
        return 0;
    } else if (!strcmp(cmd, "unload")) {
        const char *mod = (arg_offset + 1 < argc) ? argv[arg_offset + 1] : MODULE_NAME;
        printf("[*] Unloading KPM module '%s'...\n", mod);
        long ret = syscall(__NR_supercall, superkey, encode_kpm_cmd(SUPERCALL_KPM_UNLOAD), mod, NULL);
        if (ret != 0) {
            fprintf(stderr, "[-] sc_kpm_unload failed: %ld (errno=%d: %s)\n", ret, errno, strerror(errno));
            return 1;
        }
        printf("[+] Successfully unloaded KPM module '%s'!\n", mod);
        return 0;
    } else if (!strcmp(cmd, "list")) {
        char names[1024] = {0};
        long ret = syscall(__NR_supercall, superkey, encode_kpm_cmd(SUPERCALL_KPM_LIST), names, sizeof(names) - 1);
        if (ret < 0) {
            fprintf(stderr, "[-] sc_kpm_list failed: %ld (errno=%d: %s)\n", ret, errno, strerror(errno));
            return 1;
        }
        printf("[*] Loaded KPM modules:\n%s\n", names[0] ? names : "  (none)");
        return 0;
    } else if (!strcmp(cmd, "attach")) {
        if (arg_offset + 1 >= argc) {
            fprintf(stderr, "[-] Error: 'attach' requires <pid>\n");
            return 1;
        }
        snprintf(ctl_cmd, sizeof(ctl_cmd), "attach %s", argv[arg_offset + 1]);
    } else if (!strcmp(cmd, "detach")) {
        snprintf(ctl_cmd, sizeof(ctl_cmd), "detach");
    } else if (!strcmp(cmd, "hook-sc") || !strcmp(cmd, "hook_sc")) {
        if (arg_offset + 1 >= argc) {
            fprintf(stderr, "[-] Error: 'hook-sc' requires <syscall_nr>\n");
            return 1;
        }
        snprintf(ctl_cmd, sizeof(ctl_cmd), "hook_sc %s", argv[arg_offset + 1]);
    } else if (!strcmp(cmd, "unhook-sc") || !strcmp(cmd, "unhook_sc")) {
        if (arg_offset + 1 >= argc) {
            fprintf(stderr, "[-] Error: 'unhook-sc' requires <syscall_nr>\n");
            return 1;
        }
        snprintf(ctl_cmd, sizeof(ctl_cmd), "unhook_sc %s", argv[arg_offset + 1]);
    } else if (!strcmp(cmd, "hook-hw") || !strcmp(cmd, "hook_hw")) {
        if (arg_offset + 1 >= argc) {
            fprintf(stderr, "[-] Error: 'hook-hw' requires <hex_vaddr>\n");
            return 1;
        }
        snprintf(ctl_cmd, sizeof(ctl_cmd), "hook_hw %s", argv[arg_offset + 1]);
    } else if (!strcmp(cmd, "hook-func") || !strcmp(cmd, "hook_func")) {
        const char *pid_str;
        const char *spec;
        const char *nargs = NULL;
        int fpid;
        unsigned long long abs_addr = 0;
        if (arg_offset + 2 >= argc) {
            fprintf(stderr, "[-] Error: 'hook-func' requires <pid> <module!symbol | module+0xOffset | 0xAbsolute> [nargs]\n");
            return 1;
        }
        pid_str = argv[arg_offset + 1];
        spec = argv[arg_offset + 2];
        if (arg_offset + 3 < argc)
            nargs = argv[arg_offset + 3];
        fpid = atoi(pid_str);
        if (fpid <= 0) {
            fprintf(stderr, "[-] Error: invalid pid '%s'\n", pid_str);
            return 1;
        }
        if (spec[0] == '0' && (spec[1] == 'x' || spec[1] == 'X')) {
            char *endp = NULL;
            abs_addr = strtoull(spec, &endp, 16);
            if (endp == spec || *endp != '\0' || abs_addr == 0) {
                fprintf(stderr, "[-] Error: invalid absolute address '%s'\n", spec);
                return 1;
            }
            printf("[*] Using absolute address 0x%llx\n", abs_addr);
        } else if (strchr(spec, '!') != NULL) {
            const char *bang = strchr(spec, '!');
            size_t modlen = (size_t)(bang - spec);
            char mod[256];
            char sym[256];
            unsigned long long mbase = 0;
            char elf_path[512];
            unsigned long long stval = 0;
            if (modlen == 0 || modlen >= sizeof(mod) ||
                bang[1] == '\0' || strlen(bang + 1) >= sizeof(sym)) {
                fprintf(stderr, "[-] Error: bad spec '%s' (want module!symbol)\n", spec);
                return 1;
            }
            memcpy(mod, spec, modlen);
            mod[modlen] = '\0';
            snprintf(sym, sizeof(sym), "%s", bang + 1);
            if (find_module_mapping(fpid, mod, &mbase, elf_path, sizeof(elf_path)) != 0) {
                fprintf(stderr, "[-] Error: module '%s' not found in /proc/%d/maps "
                        "(no executable mapping containing substring)\n", mod, fpid);
                return 1;
            }
            if (elf_lookup_symbol(elf_path, sym, &stval) != 0) {
                fprintf(stderr, "[-] Error: symbol '%s' not found in ELF '%s' "
                        "(searched .symtab/.dynsym via section headers; "
                        "stripped binaries without section headers unsupported - "
                        "DT_HASH/GNU_HASH fallback not implemented)\n", sym, elf_path);
                return 1;
            }
            if (elf_is_exec(elf_path))
                abs_addr = stval;
            else {
                if (!elf_addr_in_load(elf_path, stval)) {
                    fprintf(stderr, "[-] Error: symbol value 0x%llx not inside "
                            "any PT_LOAD of '%s' (bad symbol or bias mismatch)\n",
                            stval, elf_path);
                    return 1;
                }
                abs_addr = mbase + stval;
            }
            printf("[*] Resolved %s!%s: base=0x%llx (%s) + st_value=0x%llx => 0x%llx\n",
                   mod, sym, mbase, elf_path, stval, abs_addr);
        } else if (strchr(spec, '+') != NULL) {
            const char *plus = strchr(spec, '+');
            size_t modlen = (size_t)(plus - spec);
            char mod[256];
            char *endp = NULL;
            unsigned long long mbase = 0;
            char elf_path[512];
            unsigned long long off = 0;
            if (modlen == 0 || modlen >= sizeof(mod) || plus[1] == '\0') {
                fprintf(stderr, "[-] Error: bad spec '%s' (want module+0xOffset)\n", spec);
                return 1;
            }
            memcpy(mod, spec, modlen);
            mod[modlen] = '\0';
            off = strtoull(plus + 1, &endp, 0);
            if (endp == plus + 1 || *endp != '\0') {
                fprintf(stderr, "[-] Error: invalid offset '%s' in spec '%s'\n", plus + 1, spec);
                return 1;
            }
            if (find_module_mapping(fpid, mod, &mbase, elf_path, sizeof(elf_path)) != 0) {
                fprintf(stderr, "[-] Error: module '%s' not found in /proc/%d/maps "
                        "(no executable mapping containing substring)\n", mod, fpid);
                return 1;
            }
            abs_addr = mbase + off;
            printf("[*] Resolved %s+0x%llx: base=0x%llx (%s) => 0x%llx\n",
                   mod, off, mbase, elf_path, abs_addr);
        } else {
            fprintf(stderr, "[-] Error: bad spec '%s' "
                    "(want module!symbol | module+0xOffset | 0xAbsolute)\n", spec);
            return 1;
        }
        if (abs_addr == 0) {
            fprintf(stderr, "[-] Error: resolution of '%s' produced null address\n", spec);
            return 1;
        }
        if (nargs)
            snprintf(ctl_cmd, sizeof(ctl_cmd), "hook_func 0x%llx %s", abs_addr, nargs);
        else
            snprintf(ctl_cmd, sizeof(ctl_cmd), "hook_func 0x%llx", abs_addr);
    } else if (!strcmp(cmd, "unhook-func") || !strcmp(cmd, "unhook_func")) {
        if (arg_offset + 1 >= argc) {
            fprintf(stderr, "[-] Error: 'unhook-func' requires <hex_addr>\n");
            return 1;
        }
        snprintf(ctl_cmd, sizeof(ctl_cmd), "unhook_func %s", argv[arg_offset + 1]);
    } else if (!strcmp(cmd, "spoof-func") || !strcmp(cmd, "spoof_func")) {
        if (arg_offset + 2 >= argc) {
            fprintf(stderr, "[-] Error: 'spoof-func' requires <hex_addr> <retval>\n");
            return 1;
        }
        snprintf(ctl_cmd, sizeof(ctl_cmd), "spoof_func %s %s",
                 argv[arg_offset + 1], argv[arg_offset + 2]);
    } else if (!strcmp(cmd, "skip-func") || !strcmp(cmd, "skip_func")) {
        if (arg_offset + 2 >= argc) {
            fprintf(stderr, "[-] Error: 'skip-func' requires <hex_addr> <retval>\n");
            return 1;
        }
        snprintf(ctl_cmd, sizeof(ctl_cmd), "skip_func %s %s",
                 argv[arg_offset + 1], argv[arg_offset + 2]);
    } else if (!strcmp(cmd, "list-func") || !strcmp(cmd, "list_func")) {
        snprintf(ctl_cmd, sizeof(ctl_cmd), "list_hw");
    } else if (!strcmp(cmd, "spoof-ret") || !strcmp(cmd, "spoof_ret")) {
        if (arg_offset + 2 >= argc) {
            fprintf(stderr, "[-] Error: 'spoof-ret' requires <syscall_nr> <retval>\n");
            return 1;
        }
        snprintf(ctl_cmd, sizeof(ctl_cmd), "spoof_ret %s %s", argv[arg_offset + 1], argv[arg_offset + 2]);
    } else if (!strcmp(cmd, "skip-call") || !strcmp(cmd, "skip_call")) {
        if (arg_offset + 2 >= argc) {
            fprintf(stderr, "[-] Error: 'skip-call' requires <syscall_nr> <fake_retval>\n");
            return 1;
        }
        snprintf(ctl_cmd, sizeof(ctl_cmd), "skip_call %s %s", argv[arg_offset + 1], argv[arg_offset + 2]);
    } else if (!strcmp(cmd, "write-mem") || !strcmp(cmd, "write_mem")) {
        if (arg_offset + 2 >= argc) {
            fprintf(stderr, "[-] Error: 'write-mem' requires <hex_addr> <hex_bytes>\n");
            return 1;
        }
        snprintf(ctl_cmd, sizeof(ctl_cmd), "mem_write %s %s", argv[arg_offset + 1], argv[arg_offset + 2]);
    } else if (!strcmp(cmd, "modules")) {
        if (arg_offset + 1 >= argc) {
            fprintf(stderr, "[-] Error: 'modules' requires <pid>\n");
            return 1;
        }
        print_modules(atoi(argv[arg_offset + 1]));
        return 0;
    } else if (!strcmp(cmd, "bpinfo")) {
        snprintf(ctl_cmd, sizeof(ctl_cmd), "bpinfo");
    } else if (!strcmp(cmd, "selftest")) {
        snprintf(ctl_cmd, sizeof(ctl_cmd), "selftest");
    } else if (!strcmp(cmd, "poll")) {
        snprintf(ctl_cmd, sizeof(ctl_cmd), "poll_events");
    } else if (!strcmp(cmd, "status")) {
        snprintf(ctl_cmd, sizeof(ctl_cmd), "status");
    } else if (!strcmp(cmd, "monitor")) {
        printf("[*] Starting kFrida real-time event monitor. Press Ctrl+C to exit.\n\n");
        signal(SIGINT, sig_handler);
        char buf[1024];
        while (g_running) {
            buf[0] = '\0';
            long ret = send_kpm_control(superkey, target_module, "poll_events", buf, sizeof(buf) - 1);
            if (ret == 0 && strcmp(buf, "NO_EVENTS\n") != 0 && strlen(buf) > 0) {
                printf("%s", buf);
                fflush(stdout);
            }
            usleep(250000); // 250ms polling
        }
        printf("\n[*] Stopped event monitor.\n");
        return 0;
    } else {
        fprintf(stderr, "[-] Error: unknown command '%s'\n", cmd);
        print_usage(argv[0]);
        return 1;
    }

    printf("[*] Sending to '%s' module: \"%s\"\n", target_module, ctl_cmd);

    char out_buf[1024] = {0};
    long ret = send_kpm_control(superkey, target_module, ctl_cmd, out_buf, sizeof(out_buf) - 1);

    if (ret != 0) {
        printf("[!] KernelPatch supercall returned %ld (errno=%d: %s)\n", ret, errno, strerror(errno));
        printf("[*] Note: Ensure KernelPatch is active with superkey '%s' and 'kfrida.kpm' is loaded.\n", superkey);
        return 1;
    }

    printf("[+] Response:\n%s\n", out_buf);
    return 0;
}
