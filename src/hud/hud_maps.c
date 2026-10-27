/* hud_maps.c -- /proc/self/maps table, safe reads, in-memory ELF lookup.
 *
 * All game memory is read through process_vm_readv on ourselves: a stale
 * pointer returns EFAULT instead of killing the render thread.
 */
#define _GNU_SOURCE
#include "hud.h"

#include <elf.h>
#include <fcntl.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

/* A fully loaded game has ~6000 mappings and AppDome's decrypted paths are
 * long: 4096 entries and a 96 KB path pool both overflowed, and the engine
 * mapping silently lost its path (so the hook scanned nothing). */
#define MAX_MAPS   16384
#define PATH_POOL  (1024 * 1024)
#define MAPS_BUF   (2048 * 1024)

typedef struct {
    uintptr_t start, end, off;
    int       prot;
    uint32_t  path_off;
} MapEnt;

static MapEnt g_maps[MAX_MAPS];
static int    g_nmaps;
static char   g_pool[PATH_POOL];
static size_t g_pool_len;
static char   g_buf[MAPS_BUF];
static int    g_pool_full;
static int    g_dbg;

#ifndef HUD_HOST_TEST
int hud_read(uintptr_t addr, void *dst, size_t len)
{
    struct iovec local = { dst, len };
    struct iovec remote = { (void *)addr, len };
    ssize_t n;
    if (!len) return 0;
    n = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
    return n == (ssize_t)len ? 0 : -1;
}
#endif

static uintptr_t parse_hex(char **pp)
{
    uintptr_t v = 0;
    char *p = *pp;
    for (;;) {
        char c = *p;
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else break;
        v = (v << 4) | (uintptr_t)d;
        p++;
    }
    *pp = p;
    return v;
}

int hud_maps_refresh(void)
{
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    ssize_t n;

    g_nmaps = 0;
    g_pool_len = 0;
    g_pool_full = 0;
    if (fd < 0) return -1;
    /* /proc/self/maps is a seq_file: one read() returns at most a page, so a
     * single 192 KB read silently parsed only the first 39 mappings -- which is
     * why libEGL was never found. Loop until EOF. */
    n = 0;
    for (;;) {
        ssize_t got = read(fd, g_buf + n, sizeof(g_buf) - 1 - (size_t)n);
        if (got <= 0) break;
        n += got;
        if ((size_t)n >= sizeof(g_buf) - 1) break;
    }
    close(fd);
    if (n <= 0) return -1;
    g_buf[n] = 0;
    hud_log("maps: read=%d", (int)n);

    return hud_maps_parse(g_buf, (size_t)n);
}

int hud_maps_parse(char *buf, size_t n)
{
    char *p = buf;
    char *end = buf + n;

    g_nmaps = 0;
    g_pool_len = 0;
    while (p < end && g_nmaps < MAX_MAPS) {
        char *line = p;
        char *nl = memchr(p, '\n', (size_t)(end - p));
        uintptr_t start, stop, off;
        int prot = 0;
        char *q = p;

        if (nl) { *nl = 0; p = nl + 1; } else { p = end; }

        start = parse_hex(&q);
        if (*q != '-') continue;
        q++;
        stop = parse_hex(&q);
        while (*q == ' ') q++;
        if (q[0] == 'r') prot |= 1;
        if (q[1] == 'w') prot |= 2;
        if (q[2] == 'x') prot |= 4;
        q += 4;
        while (*q == ' ') q++;
        off = parse_hex(&q);
        /* skip " dev inode " -- three space runs, two tokens. The first loop
         * used to be a no-op (q sits on the space after the offset), so every
         * stored path began with the inode number and path[0] != '/'. */
        while (*q == ' ') q++;
        while (*q && *q != ' ') q++;     /* dev */
        while (*q == ' ') q++;
        while (*q && *q != ' ') q++;     /* inode */
        while (*q == ' ') q++;

        g_maps[g_nmaps].start = start;
        g_maps[g_nmaps].end = stop;
        g_maps[g_nmaps].off = off;
        g_maps[g_nmaps].prot = prot;
        /* Clear the path first: this array is static and a refresh rewrites the
         * path pool from offset 0, so an entry whose new path does not fit
         * would otherwise keep last refresh's offset and resolve to whatever
         * string now lives there -- a mapping silently renamed to another
         * library. */
        g_maps[g_nmaps].path_off = 0;
        if (*q) {
            size_t len = strlen(q) + 1;
            if (g_pool_len + len < PATH_POOL) {
                memcpy(g_pool + g_pool_len, q, len);
                g_maps[g_nmaps].path_off = (uint32_t)g_pool_len;
                g_pool_len += len;
            } else if (!g_pool_full) {
                g_pool_full = 1;
                hud_log("maps: path pool full at %d entries", g_nmaps);
            }
        }
        (void)line;
        g_nmaps++;
    }
    hud_log("maps: parsed=%d pool=%d", g_nmaps, (int)g_pool_len);
    return g_nmaps;
}

static const char *map_path(const MapEnt *m)
{
    return m->path_off ? g_pool + m->path_off : "";
}

static int find_map(uintptr_t addr)
{
    int lo = 0, hi = g_nmaps - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (addr < g_maps[mid].start) hi = mid - 1;
        else if (addr >= g_maps[mid].end) lo = mid + 1;
        else return mid;
    }
    return -1;
}

int hud_addr_ok(uintptr_t addr, size_t len, int need_write)
{
    uintptr_t cur = addr, last = addr + len;
    if (!len) return 1;
    if (last < addr) return 0;
    while (cur < last) {
        int i = find_map(cur);
        if (i < 0) return 0;
        if (need_write && !(g_maps[i].prot & 2)) return 0;
        if (!need_write && !(g_maps[i].prot & 1)) return 0;
        cur = g_maps[i].end;
    }
    return 1;
}

static int looks_like_elf(uintptr_t base)
{
    Elf64_Ehdr eh;
    if (!base || hud_read(base, &eh, sizeof(eh)) != 0) return 0;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0) return 0;
    if (eh.e_ident[EI_CLASS] != ELFCLASS64) return 0;
    return eh.e_type == ET_DYN || eh.e_type == ET_EXEC;
}

uintptr_t hud_module_base(const char *needle)
{
    /* load base = mapping start - file offset. The engine lib is mapped out of
     * an APK at a large offset, so the mapping start is never the ELF base. */
    for (int i = 0; i < g_nmaps; i++) {
        const char *path = map_path(&g_maps[i]);
        uintptr_t base;
        if (!strstr(path, needle)) continue;
        if (g_maps[i].start < g_maps[i].off) continue;
        base = g_maps[i].start - g_maps[i].off;
        if (looks_like_elf(base)) return base;
    }
    return 0;
}

/* ---- in-memory ELF -------------------------------------------------------- */

typedef struct {
    uintptr_t base;
    uintptr_t symtab, strtab, hash, gnu_hash;
    uintptr_t jmprel, rela;
    size_t    pltrelsz, relasz;
    uint32_t  syment;
} ElfView;

static int elf_view(uintptr_t base, ElfView *v)
{
    Elf64_Ehdr eh;
    Elf64_Phdr ph;
    uintptr_t dyn = 0;
    size_t dynsz = 0;

    memset(v, 0, sizeof(*v));
    v->base = base;
    v->syment = sizeof(Elf64_Sym);
    if (hud_read(base, &eh, sizeof(eh)) != 0) return -1;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0) return -1;
    if (eh.e_phoff == 0 || eh.e_phnum == 0 || eh.e_phnum > 128) return -1;
    if (eh.e_phentsize < sizeof(Elf64_Phdr)) return -1;

    for (int i = 0; i < eh.e_phnum; i++) {
        uintptr_t pa = base + eh.e_phoff + (uintptr_t)i * eh.e_phentsize;
        if (hud_read(pa, &ph, sizeof(ph)) != 0) return -1;
        if (ph.p_type == PT_DYNAMIC) {
            dyn = base + ph.p_vaddr;
            dynsz = ph.p_memsz;
            break;
        }
    }
    if (!dyn) return -1;

    for (size_t off = 0; off + sizeof(Elf64_Dyn) <= dynsz && off < 256 * sizeof(Elf64_Dyn);
         off += sizeof(Elf64_Dyn)) {
        Elf64_Dyn d;
        if (hud_read(dyn + off, &d, sizeof(d)) != 0) return -1;
        if (d.d_tag == DT_NULL) break;
        /* A loaded image has these as absolute addresses; a file-mapped one
         * still holds vaddrs. Accept both by adding the base only when the
         * value cannot be an address in this process. */
        switch (d.d_tag) {
        case DT_SYMTAB:  v->symtab = d.d_un.d_ptr < base ? base + (uintptr_t)d.d_un.d_ptr : (uintptr_t)d.d_un.d_ptr; break;
        case DT_STRTAB:  v->strtab = d.d_un.d_ptr < base ? base + (uintptr_t)d.d_un.d_ptr : (uintptr_t)d.d_un.d_ptr; break;
        case DT_HASH:    v->hash = d.d_un.d_ptr < base ? base + (uintptr_t)d.d_un.d_ptr : (uintptr_t)d.d_un.d_ptr; break;
        case DT_GNU_HASH:v->gnu_hash = d.d_un.d_ptr < base ? base + (uintptr_t)d.d_un.d_ptr : (uintptr_t)d.d_un.d_ptr; break;
        case DT_JMPREL:  v->jmprel = d.d_un.d_ptr < base ? base + (uintptr_t)d.d_un.d_ptr : (uintptr_t)d.d_un.d_ptr; break;
        case DT_PLTRELSZ:v->pltrelsz = (size_t)d.d_un.d_val; break;
        case DT_RELA:    v->rela = d.d_un.d_ptr < base ? base + (uintptr_t)d.d_un.d_ptr : (uintptr_t)d.d_un.d_ptr; break;
        case DT_RELASZ:  v->relasz = (size_t)d.d_un.d_val; break;
        case DT_SYMENT:  v->syment = (uint32_t)d.d_un.d_val; break;
        default: break;
        }
    }
    return v->symtab && v->strtab ? 0 : -1;
}

static uint32_t elf_symbol_count(const ElfView *v)
{
    if (v->hash) {
        uint32_t hdr[2];
        if (hud_read(v->hash, hdr, sizeof(hdr)) == 0) return hdr[1];
    }
    if (v->gnu_hash) {
        uint32_t hdr[4];
        uint32_t maxsym = 0;
        uintptr_t buckets, chain;
        if (hud_read(v->gnu_hash, hdr, sizeof(hdr)) != 0) return 0;
        if (hdr[0] > 200000 || hdr[2] > 200000 || hdr[1] > 200000) return 0;
        buckets = v->gnu_hash + 16 + (uintptr_t)hdr[2] * 8;
        chain = buckets + (uintptr_t)hdr[0] * 4;
        for (uint32_t b = 0; b < hdr[0]; b++) {
            uint32_t idx = 0;
            if (hud_read(buckets + (uintptr_t)b * 4, &idx, 4) != 0) continue;
            if (!idx) continue;
            for (uint32_t k = 0; k < 4096; k++) {
                uint32_t val;
                if (hud_read(chain + (uintptr_t)(idx - hdr[1] + k) * 4, &val, 4) != 0) break;
                if (val & 1u) {
                    uint32_t last = idx + k;
                    if (last > maxsym) maxsym = last;
                    break;
                }
            }
        }
        return maxsym + 1;
    }
    return 0;
}

static const char *sym_name(const ElfView *v, uint32_t st_name, char *buf, size_t bufsz)
{
    uintptr_t a = v->strtab + st_name;
    size_t i;
    for (i = 0; i + 1 < bufsz; i++) {
        if (hud_read(a + i, buf + i, 1) != 0) return NULL;
        if (!buf[i]) return buf;
    }
    buf[bufsz - 1] = 0;
    return buf;
}

int hud_elf_sym(uintptr_t base, const char *name, uintptr_t *out)
{
    ElfView v;
    uint32_t nsym;
    char nb[160];

    if (elf_view(base, &v) != 0) return -1;
    nsym = elf_symbol_count(&v);
    if (!nsym || nsym > 200000) return -1;

    for (uint32_t i = 1; i < nsym; i++) {
        Elf64_Sym s;
        if (hud_read(v.symtab + (uintptr_t)i * v.syment, &s, sizeof(s)) != 0) continue;
        if (s.st_name == 0 || s.st_value == 0) continue;
        if (!sym_name(&v, s.st_name, nb, sizeof(nb))) continue;
        if (strcmp(nb, name) == 0) {
            *out = base + (uintptr_t)s.st_value;
            return 0;
        }
    }
    return -1;
}

int hud_elf_got_slots(uintptr_t base, const char *name, uintptr_t *slots, int max_slots)
{
    ElfView v;
    int found = 0;
    char nb[160];

    if (elf_view(base, &v) != 0) return 0;

    for (int pass = 0; pass < 2 && found < max_slots; pass++) {
        uintptr_t tab = pass ? v.rela : v.jmprel;
        size_t sz = pass ? v.relasz : v.pltrelsz;
        size_t nent;
        if (!tab || !sz || sz > (8u << 20)) continue;
        nent = sz / sizeof(Elf64_Rela);
        if (nent > 120000) nent = 120000;
        sz = nent * sizeof(Elf64_Rela);
        for (size_t off = 0; off + sizeof(Elf64_Rela) <= sz; off += sizeof(Elf64_Rela)) {
            Elf64_Rela r;
            uint32_t type, symidx;
            Elf64_Sym s;
            if (hud_read(tab + off, &r, sizeof(r)) != 0) break;
            type = (uint32_t)(r.r_info & 0xffffffffu);
            symidx = (uint32_t)(r.r_info >> 32);
            if (type != R_AARCH64_JUMP_SLOT && type != R_AARCH64_GLOB_DAT) continue;
            if (!symidx) continue;
            if (hud_read(v.symtab + (uintptr_t)symidx * v.syment, &s, sizeof(s)) != 0) continue;
            if (!s.st_name) continue;
            if (!sym_name(&v, s.st_name, nb, sizeof(nb))) continue;
            if (strcmp(nb, name) != 0) continue;
            slots[found++] = base + (uintptr_t)r.r_offset;
            if (found >= max_slots) break;
        }
    }
    return found;
}

int hud_maps_count(void) { return g_nmaps; }

int hud_maps_iter(int index, HudMapPub *out)
{
    if (index < 0 || index >= g_nmaps) return -1;
    out->start = g_maps[index].start;
    out->end = g_maps[index].end;
    out->off = g_maps[index].off;
    out->prot = g_maps[index].prot;
    out->path = map_path(&g_maps[index]);
    return 0;
}

int hud_map_prot(uintptr_t addr)
{
    int i = find_map(addr);
    return i < 0 ? 0 : g_maps[i].prot;
}

uintptr_t hud_engine_base(void)
{
    /* The engine is AppDome-decrypted into a deleted file under the app's data
     * dir (VHx1KJM...), so pick the LARGEST executable mapping that lives under
     * the package and is not the APK itself. Falling back to the APK mapping is
     * wrong: that one is the loader stub, not the engine. */
    uintptr_t best = 0;
    uintptr_t best_sz = 0;

    for (int i = 0; i < g_nmaps; i++) {
        const char *path = map_path(&g_maps[i]);
        uintptr_t base, sz;
        if (!(g_maps[i].prot & 4)) continue;
        if (!path[0] || path[0] != '/') continue;
        if (!strstr(path, "eightballpool")) continue;
        if (strstr(path, ".apk") || strstr(path, "libhud")) continue;
        if (g_maps[i].start < g_maps[i].off) continue;
        base = g_maps[i].start - g_maps[i].off;
        if (!looks_like_elf(base)) {
            if (g_dbg < 3) { g_dbg++; hud_log("engine: reject %p (%s)", (void *)base, path); }
            continue;
        }
        sz = g_maps[i].end - g_maps[i].start;
        if (sz > best_sz) { best_sz = sz; best = base; }
    }
    if (best) hud_log("engine: picked %p size=%u", (void *)best, (unsigned)best_sz);
    if (best) return best;

    /* last resort: a normal on-disk library */
    {
        static const char *needles[] = { "split_config.arm64_v8a", "eightballpool", NULL };
        for (int n = 0; needles[n]; n++) {
            uintptr_t b = hud_module_base(needles[n]);
            if (b) return b;
        }
    }
    return 0;
}
