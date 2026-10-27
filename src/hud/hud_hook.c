/* hud_hook.c -- catch the frame.
 *
 * Tier A: swap function pointers in writable data (zero .text writes).
 * Tier B: patch the engine's JUMP_SLOT/GLOB_DAT entry for eglSwapBuffers.
 * Tier C: inline branch at libEGL's entry (the only .text write).
 */
#define _GNU_SOURCE
#include "hud.h"

#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef unsigned int EGLBoolean;
typedef EGLBoolean (*swap_fn)(void *, void *);
typedef EGLBoolean (*swap_dmg_fn)(void *, void *, int *, int);

static swap_fn      g_real_swap;
static swap_dmg_fn  g_real_swap_dmg;
static uintptr_t    g_entry_swap;
static uintptr_t    g_entry_dmg;

static unsigned     g_frames;
static volatile int g_on = 1;
static volatile int g_in;

#define MAX_PATCH 32
static uintptr_t g_slot[MAX_PATCH];
static uintptr_t g_old[MAX_PATCH];
static int       g_npatch;
static int       g_tier;
static int       g_engine_fallback;   /* opt-in: the engine GOT is what AppDome
                                       * watches, so patching it is not default */

static uintptr_t g_tramp;
static unsigned char g_entry_bytes[16];
static int       g_entry_saved;

unsigned hud_frame_count(void) { return __atomic_load_n(&g_frames, __ATOMIC_RELAXED); }
int hud_hook_tier(void) { return g_tier; }
void hud_hook_set_enabled(int on) { __atomic_store_n(&g_on, on ? 1 : 0, __ATOMIC_RELEASE); }
int hud_hook_slots(void) { return g_npatch; }
void hud_hook_set_engine_fallback(int on) { g_engine_fallback = on ? 1 : 0; }

/* Current value of the first patched slot: if anti-tamper puts the original
 * pointer back, this stops being hud_swap. */
uintptr_t hud_hook_slot0(void)
{
    uintptr_t v = 0;
    if (g_npatch <= 0 || !g_slot[0]) return 0;
    if (hud_read(g_slot[0], &v, 8) != 0) return 0;
    return v;
}

static int g_selftest;

void hud_hook_set_selftest(int on) { g_selftest = on ? 1 : 0; }

static void draw_frame(void)
{
    HudSnap snap;
    HSol sol;
    HTrace tr;
    const HSol *sp = NULL;
    const HTrace *tp = NULL;
    int mode;

    if (g_selftest) { hud_gl_selftest(); return; }
    if (hud_snapshot_read(&snap) != 0) return;
    hud_refresh_balls(&snap);   /* live positions, not the 10 Hz snapshot */

    /* The probe's P3 asks for exactly one clone from this thread, so the
     * discovery-thread choice can be justified with a measurement. */
    if (hud_sim_probe_render_pending()) hud_sim_probe_render_once();

    mode = hud_mode();
    if ((mode & HUD_MODE_SOLVER) && hud_solve_best(&snap, -1, &sol) == 0) sp = &sol;
    if ((mode & HUD_MODE_ENGINE) && hud_trace_read(&tr) == 0) tp = &tr;
    hud_gl_draw(&snap, sp, tp);
}

__attribute__((visibility("default")))
unsigned char hud_swap(void *dpy, void *surf)
{
    unsigned f = __atomic_add_fetch(&g_frames, 1, __ATOMIC_RELAXED);
    if (f == 1 || (f % 300) == 0)
        hud_log("swap: frame=%u lr=%p dpy=%p surf=%p", f,
                __builtin_return_address(0), dpy, surf);
    hud_scan_kick();          /* normal thread context: safe to pthread_create */
    if (__atomic_load_n(&g_on, __ATOMIC_RELAXED) &&
        !__atomic_exchange_n(&g_in, 1, __ATOMIC_ACQUIRE)) {
        draw_frame();
        __atomic_store_n(&g_in, 0, __ATOMIC_RELEASE);
    }
    return g_real_swap(dpy, surf);
}

__attribute__((visibility("default")))
EGLBoolean hud_swap_dmg(void *dpy, void *surf, int *rects, int n)
{
    __atomic_add_fetch(&g_frames, 1, __ATOMIC_RELAXED);
    hud_scan_kick();
    if (__atomic_load_n(&g_on, __ATOMIC_RELAXED) &&
        !__atomic_exchange_n(&g_in, 1, __ATOMIC_ACQUIRE)) {
        draw_frame();
        __atomic_store_n(&g_in, 0, __ATOMIC_RELEASE);
    }
    return g_real_swap_dmg(dpy, surf, rects, n);
}

/* ---- tier A: value scan in writable game data ---------------------------- */

/* Write one 8-byte slot, temporarily lifting a read-only mapping. RELRO pages
 * hold the loader-resolved pointers, and a plain store there is SEGV_ACCERR. */
static int store_slot(uintptr_t slot, uintptr_t value)
{
    uintptr_t page = slot & ~(uintptr_t)(getpagesize() - 1);
    size_t len = (size_t)(slot - page) + 8;
    int prot = hud_map_prot(slot);
    int lifted = 0;

    if (!(prot & 2)) {
        if (mprotect((void *)page, len, PROT_READ | PROT_WRITE) != 0) return -1;
        lifted = 1;
    }
    __atomic_store_n((uintptr_t *)slot, value, __ATOMIC_RELEASE);
    if (lifted) mprotect((void *)page, len, prot & (PROT_READ | PROT_WRITE | PROT_EXEC));
    return 0;
}

/* Append one patch to the table. Returns 1 when the slot was rewritten. */
static int add_slot(uintptr_t slot, uintptr_t value)
{
    uintptr_t old = 0;
    if (g_npatch >= MAX_PATCH) return 0;
    if (hud_read(slot, &old, 8) != 0) return 0;
    if (old == value) return 0;
    if (store_slot(slot, value) != 0) return 0;
    g_slot[g_npatch] = slot;
    g_old[g_npatch] = old;
    g_npatch++;
    hud_log("hook: patch [%d] slot=%p old=%p prot=%d", g_npatch - 1, (void *)slot,
            (void *)old, hud_map_prot(slot));
    return 1;
}

static int engine_path(const char *path)
{
    return strstr(path, "eightballpool") || strstr(path, "split_config") ||
           strstr(path, "libgame-");
}

/* scope 0: the engine module only (its data + RELRO slots).
 * scope 1: every mapped page in the process -- a dlsym'd pointer can live in
 *          anonymous heap memory, which the module scan never sees. */
static int tier_a_scan(int scope)
{
    static unsigned char buf[1 << 20];
    HudMapPub m;
    int patched = 0;
    uintptr_t total = 0, limit = scope ? (1536u << 20) : (192u << 20);

    for (int i = 0; hud_maps_iter(i, &m) == 0; i++) {
        uintptr_t a;
        if (scope) {
            if (!(m.prot & 2)) continue;
        } else if (!m.path || !engine_path(m.path)) {
            continue;
        }
        if (m.path) {
            if (strstr(m.path, "libhud")) continue;   /* never patch ourselves */
            if (m.path[0] == '[') continue;           /* [stack] [vvar] [vsyscall] */
            if (strstr(m.path, "/dev/")) continue;
            if (strstr(m.path, "/system/fonts/")) continue;
        } else if (scope && (m.end - m.start) < (64u << 10)) {
            continue;                                 /* tiny anon: not a table */
        }
        if (m.end - m.start < 8) continue;
        if (total > limit) break;
        total += m.end - m.start;
        for (a = m.start; a < m.end && g_npatch < MAX_PATCH; a += sizeof(buf)) {
            size_t n = (size_t)(m.end - a);
            if (n > sizeof(buf)) n = sizeof(buf);
            if (hud_read(a, buf, n) != 0) continue;
            for (size_t o = 0; o + 8 <= n; o += 8) {
                uintptr_t v;
                memcpy(&v, buf + o, 8);
                if (v != g_entry_swap && !(g_entry_dmg && v == g_entry_dmg)) continue;
                if (add_slot(a + o, v == g_entry_swap ? (uintptr_t)hud_swap
                                                      : (uintptr_t)hud_swap_dmg))
                    patched++;
                if (g_npatch >= MAX_PATCH) break;
            }
        }
    }
    hud_log("hook: tierA%s scanned=%luMB new=%d total=%d", scope ? "+all" : "",
            (unsigned long)(total >> 20), patched, g_npatch);
    return patched;
}

/* ---- tier D: libEGL's own dispatch slot ---------------------------------- */

/* /system/lib64/libEGL.so resolves the implementation once:
 *
 *     adrp x8, page
 *     ldr  x8, [x8, #off1]     ; x8 = egl_impl table
 *     ldr  x8, [x8, #off2]     ; x8 = eglSwapBuffersWithDamageKHRImpl
 *     blr  x8
 *
 * Both eglSwapBuffers and eglSwapBuffersWithDamageKHR end in that same blr, so
 * rewriting the one table entry intercepts every swap in the process with the
 * untouched arguments. The table lives on the heap (writable, not RELRO), and
 * nothing outside libEGL checks it -- unlike the engine's own GOT, which is what
 * AppDome watches. */

static int decode_adrp(uint32_t in, uintptr_t pc, uintptr_t *out, int *rd)
{
    int64_t imm;
    if ((in & 0x9F000000u) != 0x90000000u) return 0;
    imm = (int64_t)((in >> 5) & 0x7FFFFu) << 2;
    imm |= (int64_t)((in >> 29) & 3u);
    if (imm & (1 << 20)) imm -= (1 << 21);
    *rd = (int)(in & 0x1F);
    *out = (pc & ~(uintptr_t)0xFFF) + (uintptr_t)(imm << 12);
    return 1;
}

static int decode_ldr64(uint32_t in, int *rn, int *rt, uintptr_t *off)
{
    if ((in & 0xFFC00000u) != 0xF9400000u) return 0;
    *rn = (int)((in >> 5) & 0x1F);
    *rt = (int)(in & 0x1F);
    *off = (uintptr_t)(((in >> 10) & 0xFFFu) * 8);
    return 1;
}

static int tier_d(uintptr_t entry)
{
    unsigned char buf[96];
    uintptr_t page = 0, off1 = 0, off2 = 0, table = 0, slot = 0, cur = 0;
    int rd = -1, i;

    if (!entry || hud_read(entry, buf, sizeof(buf)) != 0) return 0;

    /* The loads are not adjacent in the real prologue (two movs sit between
     * the adrp and the first ldr), so walk a window instead of a fixed stride. */
    {
        int found = 0, j, k, l;
        uint32_t insn[24];
        for (i = 0; i < 24; i++) memcpy(&insn[i], buf + i * 4, 4);
        for (i = 0; i < 20 && !found; i++) {
            int rd1, rt1, rd2, rt2;
            uintptr_t o1, o2;
            if (!decode_adrp(insn[i], entry + (uintptr_t)i * 4, &page, &rd)) continue;
            for (j = i + 1; j <= i + 8 && j < 24; j++) {
                if (!decode_ldr64(insn[j], &rd1, &rt1, &o1) || rd1 != rd) continue;
                for (k = j + 1; k <= j + 8 && k < 24; k++) {
                    if (!decode_ldr64(insn[k], &rd2, &rt2, &o2) || rd2 != rt1) continue;
                    for (l = k + 1; l <= k + 4 && l < 24; l++) {
                        if ((insn[l] & 0xFFFFFC1Fu) != 0xD63F0000u) continue;
                        if ((int)((insn[l] >> 5) & 0x1F) != rt2) continue;
                        off1 = o1;
                        off2 = o2;
                        found = 1;
                        break;
                    }
                    if (found) break;
                }
                if (found) break;
            }
        }
        if (!found) {
            uint32_t w0, w1, w2, w3, w4, w5, w6, w7;
            memcpy(&w0, buf, 4); memcpy(&w1, buf + 4, 4);
            memcpy(&w2, buf + 8, 4); memcpy(&w3, buf + 12, 4);
            memcpy(&w4, buf + 16, 4); memcpy(&w5, buf + 20, 4);
            memcpy(&w6, buf + 24, 4); memcpy(&w7, buf + 28, 4);
            hud_log("hook: D pattern not found at %p: %08x %08x %08x %08x "
                    "%08x %08x %08x %08x", (void *)entry, w0, w1, w2, w3, w4, w5,
                    w6, w7);
            return 0;
        }
    }
    if (hud_read(page + off1, &table, 8) != 0 || !table) {
        hud_log("hook: D table unreadable (%p)", (void *)(page + off1));
        return 0;
    }
    slot = table + off2;
    if (hud_read(slot, &cur, 8) != 0 || !cur) {
        hud_log("hook: D slot unreadable %p", (void *)slot);
        return 0;
    }
    hud_log("hook: D table=%p slot=%p impl=%p", (void *)table, (void *)slot,
            (void *)cur);
    g_real_swap_dmg = (swap_dmg_fn)cur;
    g_real_swap = (swap_fn)cur;
    if (!add_slot(slot, (uintptr_t)hud_swap_dmg)) {
        hud_log("hook: D patch refused (prot=%d)", hud_map_prot(slot));
        return 0;
    }
    return 1;
}

/* ---- tier B: relocation slots -------------------------------------------- */


static int tier_b(uintptr_t base)
{
    uintptr_t slots[8];
    int n, patched = 0;

    n = hud_elf_got_slots(base, "eglSwapBuffers", slots, 8);
    for (int i = 0; i < n; i++) patched += add_slot(slots[i], (uintptr_t)hud_swap);
    if (g_entry_dmg) {
        n = hud_elf_got_slots(base, "eglSwapBuffersWithDamageKHR", slots, 8);
        for (int i = 0; i < n; i++) patched += add_slot(slots[i], (uintptr_t)hud_swap_dmg);
    }
    hud_log("hook: tierB got=%d new=%d total=%d", n, patched, g_npatch);
    return patched;
}

/* ---- tier C: inline branch + trampoline ---------------------------------- */

static int pc_relative(uint32_t insn)
{
    if ((insn & 0x1F000000u) == 0x10000000u) return 1; /* adr/adrp */
    if ((insn & 0x7C000000u) == 0x14000000u) return 1; /* b/bl */
    if ((insn & 0x7E000000u) == 0x34000000u) return 1; /* cbz/cbnz */
    if ((insn & 0x7E000000u) == 0x36000000u) return 1; /* tbz/tbnz */
    if ((insn & 0x3B000000u) == 0x18000000u) return 1; /* ldr literal / prfm */
    return 0;
}

static int tier_c(uintptr_t entry, void *wrapper, void **real_out)
{
    uintptr_t page = entry & ~(uintptr_t)(getpagesize() - 1);
    unsigned char stub[16];
    uint64_t target = (uint64_t)(uintptr_t)wrapper;
    uint64_t back;
    unsigned char *tramp;
    uint32_t i0, i1, i2, i3;

    if (hud_read(entry, g_entry_bytes, 16) != 0) {
        hud_log("hook: C read fail @%p", (void *)entry);
        return 0;
    }
    memcpy(&i0, g_entry_bytes, 4);
    memcpy(&i1, g_entry_bytes + 4, 4);
    memcpy(&i2, g_entry_bytes + 8, 4);
    memcpy(&i3, g_entry_bytes + 12, 4);
    if (pc_relative(i0) || pc_relative(i1) || pc_relative(i2) || pc_relative(i3)) {
        hud_log("hook: C pc-relative entry %08x %08x %08x %08x", i0, i1, i2, i3);
        return 0;
    }

    tramp = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tramp == MAP_FAILED) {
        hud_log("hook: C mmap RWX fail errno=%d", errno);
        return 0;
    }
    memcpy(tramp, g_entry_bytes, 16);
    back = (uint64_t)(entry + 16);
    {
        uint32_t s0 = 0x58000050u; /* ldr x16, #8 */
        uint32_t s1 = 0xD61F0200u; /* br x16 */
        memcpy(tramp + 16, &s0, 4);
        memcpy(tramp + 20, &s1, 4);
        memcpy(tramp + 24, &back, 8);
    }
    __builtin___clear_cache((char *)tramp, (char *)tramp + 32);

    if (mprotect((void *)page, 2 * (size_t)getpagesize(),
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        hud_log("hook: C mprotect RWX fail errno=%d prot=%d", errno,
                hud_map_prot(page));
        munmap(tramp, 4096);
        return 0;
    }
    memcpy(stub, &(uint32_t){0x58000050u}, 4);
    memcpy(stub + 4, &(uint32_t){0xD61F0200u}, 4);
    memcpy(stub + 8, &target, 8);
    memcpy((void *)entry, stub, 16);
    __builtin___clear_cache((char *)entry, (char *)entry + 16);

    g_tramp = (uintptr_t)tramp;
    g_entry_saved = 1;
    *real_out = tramp;
    return 1;
}

/* ---- fetch hook: the ball array without a scan ----------------------------
 *
 * physics_step materialises the rack array one instruction before the fetch:
 *
 *     +0x178  ldur x8, [x29, #-0x58]       ; array base, from a stack slot
 *     +0x17C  ldr  x26, [x8, x27, lsl #3]  ; the ball          <- ball_fetch
 *
 * Nothing in memory points at the array -- it is produced by a getter and
 * parked on the stack (docs/SIM-FUNCTION.md; a 1.87 GB scan found only our own
 * copies).  So patch that single instruction with a 4-byte branch to a stub
 * that records x8 and replays it: three instructions, sixteen times per step,
 * which is cheaper than any sweep and the only in-process way to get the
 * array at all.  The stub lives in its own RWX page within branch range and
 * keeps the captured pointer at +0x800 of that page, because adrp cannot
 * reach libhud's own data from the engine module.
 */
#define FETCH_INSN 0xF87B791Au           /* ldr x26, [x8, x27, lsl #3] */
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
static volatile uintptr_t g_fetch_arr;   /* written by the stub, read by scan */
static int g_fetch_hooked;

int hud_hook_fetch_install(uintptr_t fetch)
{
    uint32_t orig = 0, code[7];
    uintptr_t page = 0, back, slot = (uintptr_t)&g_fetch_arr;
    int i, k;

    if (g_fetch_hooked) return 1;
    if (!fetch || (fetch & 3)) return 0;
    if (hud_read(fetch, &orig, 4) != 0) return 0;
    if (orig != FETCH_INSN) {
        hud_log("hook: fetch %p holds %08x, not ldr x26,[x8,x27,lsl#3]",
                (void *)fetch, orig);
        return 0;
    }
    /* A 4-byte b carries 26 bits of words, so the stub must live within
     * 128 MB.  Everything near the fetch is mapped (the engine module is 70 MB
     * and the heap sits either side), so a plain hint never lands in range --
     * walk outwards with MAP_FIXED_NOREPLACE and take the first free page. */
    for (i = 0; i < (1 << 27) && !page; i += 0x10000) {
        uintptr_t cand[2];
        int nc = 0;
        if (fetch > (uintptr_t)i) cand[nc++] = (fetch - i) & ~(uintptr_t)0xFFF;
        cand[nc++] = (fetch + i) & ~(uintptr_t)0xFFF;
        for (k = 0; k < nc; k++) {
            void *m = mmap((void *)cand[k], 4096, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                           -1, 0);
            if (m == MAP_FAILED) continue;
            if ((uintptr_t)m != cand[k]) { munmap(m, 4096); continue; }
            page = (uintptr_t)m;
            break;
        }
    }
    if (!page) {
        hud_log("hook: no free page within 128 MB of %p", (void *)fetch);
        return 0;
    }

    /* The captured pointer lives in libhud's bss, not in the stub page: the
     * page is made read-execute after the code is written, because an anon
     * RWX mapping is exactly what AppDome watches for.  adrp cannot reach
     * libhud from the engine module, so the address is materialised. */
    back = fetch + 4;
    code[0] = 0xD2800000u | (uint32_t)((slot & 0xFFFFu) << 5) | 17u;
    code[1] = 0xF2A00000u | (uint32_t)(((slot >> 16) & 0xFFFFu) << 5) | 17u;
    code[2] = 0xF2C00000u | (uint32_t)(((slot >> 32) & 0xFFFFu) << 5) | 17u;
    code[3] = 0xF2E00000u | (uint32_t)(((slot >> 48) & 0xFFFFu) << 5) | 17u;
    code[4] = 0xF9000228u;                       /* str x8, [x17]            */
    code[5] = orig;                              /* the displaced ldr        */
    code[6] = 0x14000000u |
              (uint32_t)(((long)(back - (page + 24)) >> 2) & 0x03FFFFFF);
    memcpy((void *)page, code, sizeof(code));
    __builtin___clear_cache((char *)page, (char *)page + sizeof(code));
    if (mprotect((void *)page, 4096, PROT_READ | PROT_EXEC) != 0) {
        hud_log("hook: stub mprotect RX fail errno=%d", errno);
        munmap((void *)page, 4096);
        return 0;
    }

    if (mprotect((void *)(fetch & ~(uintptr_t)(getpagesize() - 1)),
                 2 * (size_t)getpagesize(),
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        hud_log("hook: fetch mprotect fail errno=%d", errno);
        munmap((void *)page, 4096);
        return 0;
    }
    {
        uint32_t br = 0x14000000u |
                      (uint32_t)(((long)(page - fetch) >> 2) & 0x03FFFFFF);
        memcpy((void *)fetch, &br, 4);
        __builtin___clear_cache((char *)fetch, (char *)fetch + 4);
    }
    g_fetch_hooked = 1;
    hud_log("hook: fetch %p -> stub %p (slot %p)", (void *)fetch,
            (void *)page, (void *)slot);
    hud_log("hook: WARNING this writes the engine module, which is what the "
            "app's tamper check watches (measured: killed ~2 min into a match)");
    return 1;
}

uintptr_t hud_fetch_array(void)
{
    if (!g_fetch_hooked) return 0;
    return __atomic_load_n(&g_fetch_arr, __ATOMIC_RELAXED);
}

/* ---- install / revert ----------------------------------------------------- */

/* The game calls the AOSP wrapper (/system/lib64/libEGL.so), not the vendor
 * implementation (/vendor/lib64/egl/libEGL_mtk.so) -- the tombstone for the
 * MTK teardown race shows libEGL.so -> libIMGegl. Resolve the wrapper first,
 * otherwise tier A compares against an address nothing ever stores. */
static uintptr_t resolve_entry(const char *name)
{
    static const char *mods[] = { "/libEGL.so", "libEGL_mtk.so", NULL };
    for (int i = 0; mods[i]; i++) {
        uintptr_t base = hud_module_base(mods[i]);
        uintptr_t fn = 0;
        if (!base) continue;
        if (hud_elf_sym(base, name, &fn) == 0) {
            hud_log("hook: %s in %s @ %p", name, mods[i], (void *)fn);
            return fn;
        }
    }
    return 0;
}

/* Runs on the discovery thread. Stages are ordered cheapest first and every
 * one logs its own outcome, so a silent failure is impossible. */
int hud_hook_install(void)
{
    uintptr_t engine;

    hud_log("hook: stage=resolve");
    g_entry_swap = resolve_entry("eglSwapBuffers");
    g_entry_dmg = resolve_entry("eglSwapBuffersWithDamageKHR");
    if (!g_entry_swap) {
        hud_log("hook: eglSwapBuffers not found in libEGL");
        return 0;
    }
    g_real_swap = (swap_fn)g_entry_swap;
    if (g_entry_dmg) g_real_swap_dmg = (swap_dmg_fn)g_entry_dmg;
    hud_log("hook: egl=%p dmg=%p", (void *)g_entry_swap, (void *)g_entry_dmg);

    hud_maps_refresh();
    engine = hud_engine_base();
    hud_log("hook: engine=%p", (void *)engine);

    /* 0: libEGL's implementation table. One slot, correct arguments, and the
     *    engine's own (AppDome-watched) memory is left untouched. */
    if (tier_d(g_entry_swap)) {
        g_tier = 4;
        hud_log("hook: tier=D slots=%d", g_npatch);
        return g_npatch;
    }

    if (!g_engine_fallback) {
        hud_log("hook: engine fallback off (tier D only)");
        return 0;
    }

    /* 1: pointers stored in the engine module itself (data + RELRO). */
    tier_a_scan(0);
    /* 2: the module's relocation slots (JUMP_SLOT/GLOB_DAT). */
    if (engine) tier_b(engine);
    /* 3: every writable page -- covers dlsym'd pointers on the heap, which is
     *    how a protected engine resolves EGL. Runs even when stage 1 hit: the
     *    engine can hold the pointer in more than one place (it does -- the
     *    module slot only fires for the first few frames). */
    hud_log("hook: stage=heap");
    tier_a_scan(1);
    if (g_npatch > 0) {
        g_tier = 1;
        hud_log("hook: hooked slots=%d", g_npatch);
        return g_npatch;
    }
    /* 4: inline branch at the libEGL entry (needs a writable exec page). */
    if (tier_c(g_entry_swap, (void *)hud_swap, (void **)&g_real_swap)) {
        g_tier = 3;
        g_npatch = 1;
        hud_log("hook: tier=C (inline, .text write)");
        return 1;
    }
    hud_log("hook: no tier matched (A module+B+A heap+C all failed)");
    return 0;
}

void hud_hook_revert(void)
{
    for (int i = 0; i < g_npatch; i++) {
        if (!g_slot[i]) continue;
        store_slot(g_slot[i], g_old[i]);
    }
    g_npatch = 0;
    if (g_entry_saved) {
        memcpy((void *)g_entry_swap, g_entry_bytes, 16);
        __builtin___clear_cache((char *)g_entry_swap, (char *)g_entry_swap + 16);
        g_entry_saved = 0;
    }
    if (g_tramp) {
        munmap((void *)g_tramp, 4096);
        g_tramp = 0;
    }
}

int hud_hook_escalate(void)
{
    uintptr_t engine = hud_engine_base();
    hud_log("hook: escalate (tier=%d engine=%p)", g_tier, (void *)engine);
    hud_hook_revert();
    g_tier = 0;
    if (engine && tier_b(engine) > 0) {
        g_tier = 1;
        hud_log("hook: escalated to tier=B slots=%d", g_npatch);
        return g_npatch;
    }
    if (tier_c(g_entry_swap, (void *)hud_swap, (void **)&g_real_swap)) {
        g_tier = 3;
        g_npatch = 1;
        hud_log("hook: escalated to tier=C");
        return 1;
    }
    hud_log("hook: escalate failed");
    return 0;
}
