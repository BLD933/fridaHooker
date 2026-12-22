/* hud_scan.c -- find the game objects and publish an immutable snapshot.
 *
 * Runs on its own thread. Every read goes through process_vm_readv so a stale
 * pointer is an EFAULT, not a SIGSEGV in the render thread.
 */
#define _GNU_SOURCE
#include "hud.h"

#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static HudCfg    g_cfg;
static int       g_started;
static volatile int g_stop;

static HudSnap   g_snap;
static volatile uint32_t g_seq;

static uintptr_t g_base;
static uintptr_t g_gm, g_table, g_shot, g_holder, g_english;
static int       g_last_group = -1;
static uintptr_t g_array;
static uintptr_t g_arr_table;   /* Table the adopted array belongs to */
/* The array a finished match used.  A new rack is the same size allocation and
 * almost always lands in the same malloc bin, so the old address is worth one
 * validation -- and a +-2 MB window around it is worth one probe -- before
 * anything sweeps the heap.  Kept across rescans on purpose. */
static uintptr_t g_prev_arr;
static int       g_have_gm, g_have_array;
static int       g_fetch_tried;   /* --flags 8 install attempted */
static double    g_t_file;        /* last poll of /data/local/tmp/hud.array */

/* Several 16-slot arrays of ball pointers can exist: the engine keeps the live
 * one, and renderer/serialiser copies come and go. A copy validates once and is
 * gone a frame later, so a candidate is remembered and re-tested instead of
 * being thrown away -- otherwise the sweep keeps finding a fresh copy, failing
 * to read it back, and never settles on the real array. */
#define MAX_CAND 8
static uintptr_t g_cand[MAX_CAND];
static int       g_ncand;
static uintptr_t g_lo, g_hi;   /* address window of the process */

static unsigned char g_scratch[1 << 20];

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static ssize_t read_some(uintptr_t addr, void *dst, size_t len)
{
    struct iovec local = { dst, len };
    struct iovec remote = { (void *)addr, len };
    return process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
}

/* Only touch pages that are resident right now.
 *
 * A sweep of the anonymous heap is dominated by page faults, not by memcmp:
 * on this phone most of the 260 MB is swapped out, and reading it pages it
 * back in -- the paging pressure that got the game killed by its own
 * response-time watchdog.  mincore() is allowed for an unprivileged process
 * and answers per page, so the sweep can walk only the hot part of the heap.
 * The objects we look for (the gm, the live rack) are touched by the engine
 * every frame and are therefore always resident, so skipping the rest does
 * not lose them; when residency cannot be determined the whole range is
 * returned unchanged and the old behaviour stands.
 *
 * Returns the length of the resident run that starts at addr (<= len). */
static int g_filter_ok = 1;      /* cleared after a fruitless filtered pass */

/* A full pass found nothing.  If it ran filtered, the next one runs
 * unfiltered: a page that is cold right now may be the one holding the object,
 * and skipping it must never be permanent. */
static void filter_miss(void)
{
    g_filter_ok = !g_filter_ok;
}

static size_t resident_run(uintptr_t addr, size_t len)
{
    static unsigned char vec[4096];             /* 4 KB pages: 16 MB worth */
    long pg = sysconf(_SC_PAGESIZE);
    uintptr_t base;
    size_t off, pages, i;

    if (!g_filter_ok) return len;
    if (pg <= 0) return len;
    base = addr & ~(uintptr_t)(pg - 1);
    off = (size_t)(addr - base);
    pages = (off + len + (size_t)pg - 1) / (size_t)pg;
    if (pages > sizeof(vec)) return len;
    if (mincore((void *)base, pages * (size_t)pg, vec) != 0) return len;
    for (i = off / (size_t)pg; i < pages; i++)
        if (!(vec[i] & 1)) return i * (size_t)pg - off;
    return len;
}

static void publish(const HudSnap *s)
{
    uint32_t seq = g_seq;
    __atomic_store_n(&g_seq, seq + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    memcpy(&g_snap, s, sizeof(*s));
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&g_seq, seq + 2, __ATOMIC_RELAXED);
}

int hud_snapshot_read(HudSnap *out)
{
    for (int i = 0; i < 4; i++) {
        uint32_t s1 = __atomic_load_n(&g_seq, __ATOMIC_ACQUIRE);
        if (s1 & 1) continue;
        memcpy(out, &g_snap, sizeof(*out));
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&g_seq, __ATOMIC_RELAXED) == s1)
            return out->have_gm ? 0 : -1;
    }
    return -1;
}

static void update_window(void)
{
    HudMapPub m;
    g_lo = ~(uintptr_t)0;
    g_hi = 0;
    for (int i = 0; hud_maps_iter(i, &m) == 0; i++) {
        if (m.start < g_lo) g_lo = m.start;
        if (m.end > g_hi) g_hi = m.end;
    }
}

static int heap_ptr(uintptr_t v)
{
    return v >= g_lo && v < g_hi && (v & 7) == 0;
}

static int derives_from(uintptr_t cls, uintptr_t want)
{
    for (int i = 0; i < 8 && cls; i++) {
        uint64_t parent = 0;
        if (cls == want) return 1;
        if (hud_read(cls + 8, &parent, 8) != 0) return 0;
        cls = (uintptr_t)parent;
    }
    return 0;
}

int hud_is_table(uintptr_t addr)
{
    uint64_t cls = 0;

    if (!addr || !g_base) return 0;
    if (hud_read(addr, &cls, 8) != 0) return 0;
    return derives_from((uintptr_t)cls, g_base + HUD_TABLE_CLASS_OFF);
}

/* ---- the clone source ----------------------------------------------------- */

/* Copy the 16 live ball structs, whole, into the caller's block.
 *
 * The engine's step() needs the real 384 bytes -- not a struct rebuilt from the
 * fields the overlay parses -- because a pot re-parents ball+0x18 and edits the
 * scene graph. Every check below rejects a block that would fault the child or
 * silently simulate the wrong rack. */
int hud_live_structs(unsigned char *dst, uint64_t ids[16], int *n_out)
{
    uint64_t ptrs[16];
    int seen[16];

    if (!dst) return -1;
    if (!g_have_array || !g_array) return -1;
    if (hud_read(g_array, ptrs, sizeof(ptrs)) != 0) {
        /* The array died under us -- the match ended.  Force a re-scan so the
         * next match is picked up automatically instead of failing forever. */
        g_have_array = 0;
        hud_log("live: array unreadable, re-scanning");
        return -2;
    }

    memset(seen, 0, sizeof(seen));
    int live = 0;
    for (int i = 0; i < 16; i++) {
        unsigned char *b = dst + (size_t)i * HUD_BALL_SIZE;
        double hw = 0.0;
        uint64_t inst = 0;
        int32_t id = -1;

        /* A potted ball has no struct: the game NULLs its slot in the array.
         * That is the normal state of a match in progress, not a dead array --
         * rejecting it here is what disabled the engine mid-rack.  Keep the
         * slot, tag it -1, and leave the caller to fill it (see build() in
         * hud_sim.c, which clones a live struct so no pointer in the block is
         * stale).  dst bytes for a skipped slot are untouched and meaningless. */
        if (!ptrs[i]) {
            if (ids) ids[i] = (uint64_t)-1;
            continue;
        }
        live++;
        if (hud_read((uintptr_t)ptrs[i], b, HUD_BALL_SIZE) != 0) {
            g_have_array = 0;
            hud_log("live: ball slot %d unreadable, re-scanning", i);
            return -4;
        }
        memcpy(&hw, b + HUD_BALL_HALFWIDTH, 8);
        /* Wide sanity band: rejects stale/garbage arrays while tolerating
         * other table sizes (the exact 136.0 only holds on one table). */
        if (!(hw > 50.0 && hw < 500.0)) { g_have_array = 0; return -5; }
        memcpy(&inst, b + HUD_BALL_INSTANCE, 8);
        if (!inst) { g_have_array = 0; return -6; }      /* freed: the child faults */
        memcpy(&id, b + HUD_BALL_ID, 4);
        if (id < 0 || id > 15 || seen[id]) { g_have_array = 0; return -7; }
        seen[id] = 1;
        if (ids) ids[i] = (uint64_t)id;
    }
    if (n_out) *n_out = live;
    if (!live) { g_have_array = 0; return -3; }
    return 0;
}

/* A digest both sides can compute: the overlay from a HudSnap, the simulator
 * from the bytes it is about to hand the child. Quantised so float noise from a
 * re-read does not look like a new rack. */
uint64_t hud_digest_balls(const int32_t *id, const int32_t *st,
                          const double *x, const double *y, int n)
{
    uint64_t h = 1469598103934665603ull;      /* FNV-1a 64 */

    for (int i = 0; i < n; i++) {
        long long qx = (long long)(x[i] * 100.0 + (x[i] < 0 ? -0.5 : 0.5));
        long long qy = (long long)(y[i] * 100.0 + (y[i] < 0 ? -0.5 : 0.5));
        uint32_t row[4];
        row[0] = (uint32_t)id[i];
        row[1] = (uint32_t)st[i];
        row[2] = (uint32_t)qx;
        row[3] = (uint32_t)qy;
        for (int k = 0; k < 4; k++) {
            h ^= (uint64_t)row[k];
            h *= 1099511628211ull;
        }
    }
    return h;
}

/* ---- gm ------------------------------------------------------------------ */

static int validate_gm(uintptr_t gm, uintptr_t base)
{
    uint64_t cls = 0, table = 0, shot = 0, tcls = 0, scls = 0;
    if (!hud_addr_ok(gm, 0x500, 0)) return 0;
    if (hud_read(gm, &cls, 8) != 0) return 0;
    if (!derives_from((uintptr_t)cls, base + HUD_GM_CLASS_OFF)) return 0;
    if (hud_read(gm + HUD_GM_TABLE, &table, 8) != 0 || !table) return 0;
    if (hud_read((uintptr_t)table, &tcls, 8) != 0) return 0;
    if (!derives_from((uintptr_t)tcls, base + HUD_TABLE_CLASS_OFF)) return 0;
    if (hud_read(gm + HUD_GM_SHOT, &shot, 8) != 0 || !shot) return 0;
    if (hud_read((uintptr_t)shot, &scls, 8) != 0) return 0;
    if (!derives_from((uintptr_t)scls, base + HUD_CUE_CLASS_OFF)) return 0;
    return 1;
}

/* Resumable and time-budgeted.  Without a gm -- the lobby, the menu, a load
 * screen -- the old version read every anonymous writable page again on every
 * 8 ms poll: a whole-heap read 125 times a second, forever.  That is the same
 * paging pressure that got the process killed by the response-time watchdog,
 * so the scan now yields after 'budget' seconds, resumes from its cursor, and
 * waits 2 s after a complete fruitless pass. */
static int       g_gm_map = -1;     /* -1 = next call starts a new pass */
static uintptr_t g_gm_at;
static double    g_gm_wait;

static uintptr_t scan_gm(uintptr_t base, double budget)
{
    uintptr_t want = base + HUD_GM_CLASS_OFF;
    HudMapPub m;
    double deadline = now_s() + budget;

    if (now_s() < g_gm_wait) return 0;
    if (g_gm_map < 0) g_gm_map = 0;

    for (int i = g_gm_map; hud_maps_iter(i, &m) == 0; i++) {
        uintptr_t a;
        if (!(m.prot & 2) || (m.path && m.path[0] == '/') ||
            (m.end - m.start) < 0x1000) {
            g_gm_at = 0;
            g_gm_map = i + 1;
            continue;                                  /* anon malloc arenas only */
        }
        for (a = g_gm_at > m.start ? g_gm_at : m.start; a + 8 <= m.end; ) {
            size_t n = (size_t)(m.end - a);
            size_t run;
            ssize_t got;
            if (n > sizeof(g_scratch)) n = sizeof(g_scratch);
            /* Same residency filter as the rack sweep: a gm that the engine
             * is using is in RAM, and the rest of the arena is not worth
             * faulting back in. */
            run = resident_run(a, n);
            if (run < 8) { a += 4096; continue; }
            got = read_some(a, g_scratch, run);
            if (got >= 8) {
                for (size_t o = 0; o + 8 <= (size_t)got; o += 8) {
                    uintptr_t v;
                    memcpy(&v, g_scratch + o, 8);
                    if (v != want) continue;
                    if (validate_gm(a + o, base)) {
                        g_gm_map = -1;
                        g_gm_at = 0;
                        g_filter_ok = 1;
                        hud_log("scan: gm=%p", (void *)(a + o));
                        return a + o;
                    }
                }
            }
            a += got > 0 ? (uintptr_t)got : 4096;
            if (now_s() > deadline) {
                g_gm_at = a;
                g_gm_map = i;
                return 0;
            }
        }
        g_gm_at = 0;
        g_gm_map = i + 1;
        if (now_s() > deadline) return 0;
    }
    g_gm_map = -1;
    g_gm_at = 0;
    g_gm_wait = now_s() + 2.0;
    filter_miss();
    return 0;
}

/* ---- balls --------------------------------------------------------------- */

static int ball_ok(uintptr_t p, HBall *out)
{
    unsigned char buf[0xB0];
    double x, y, vx, vy;
    int32_t state, id;
    if (!heap_ptr(p)) return 0;
    if (hud_read(p, buf, sizeof(buf)) != 0) return 0;
    memcpy(&x, buf + HUD_BALL_POS, 8);
    memcpy(&y, buf + HUD_BALL_POS + 8, 8);
    memcpy(&vx, buf + HUD_BALL_VEL, 8);
    memcpy(&vy, buf + HUD_BALL_VEL + 8, 8);
    memcpy(&state, buf + HUD_BALL_STATE, 4);
    memcpy(&id, buf + HUD_BALL_ID, 4);
    /* The engine's own discriminator: +0x10 is the table halfwidth, 136.0 on
     * this table for every ball (docs/CONSOLIDATED.md section 3).  Same wide
     * band as ball_block_read() so a different table size still passes; the
     * job here is to reject NaN, zero and garbage, which is every pointer
     * that is not a ball. */
    {
        double hw;
        memcpy(&hw, buf + HUD_BALL_HALFWIDTH, 8);
        if (!(hw > 50.0 && hw < 500.0)) return 0;
    }
    if (!(x > -400.0 && x < 400.0)) return 0;
    if (!(y > -400.0 && y < 400.0)) return 0;
    if (state != 1 && state != 2 && state != 4) return 0;
    if (id < 0 || id > 15) return 0;
    if (out) {
        out->x = x; out->y = y;
        out->vx = vx; out->vy = vy;
        out->state = state; out->id = id;
    }
    return 1;
}

static int read_balls(uintptr_t arr, HudSnap *s)
{
    uint64_t ptrs[16];
    int n = 0;
    if (!heap_ptr(arr)) return -1;
    if (hud_read(arr, ptrs, sizeof(ptrs)) != 0) return -1;
    for (int i = 0; i < 16; i++) {
        /* -1, not i: an empty slot must never look like ball 0. The rack array
         * is not indexed by ball id -- slot 0 is often NULL while the cue ball
         * sits in slot 1 -- and a zeroed slot with id 0 made find_ball(0)
         * return the dead entry, so the solver thought the cue was missing. */
        s->b[i].id = -1;
        s->b[i].state = 4;
        s->b[i].x = s->b[i].y = 0.0;
        if (!ptrs[i]) continue;
        if (ball_ok((uintptr_t)ptrs[i], &s->b[i])) n++;
    }
    s->n = n;
    return n >= 1 ? 0 : -1;
}

/* A candidate array: 16 slots, each NULL or a plausible ball pointer. */
static int array_ok(uintptr_t arr, int *count_out)
{
    uint64_t ptrs[16];
    int n = 0, seen[16];
    if (!heap_ptr(arr)) return 0;
    if (hud_read(arr, ptrs, sizeof(ptrs)) != 0) return 0;
    memset(seen, 0, sizeof(seen));
    for (int i = 0; i < 16; i++) {
        HBall b;
        if (!ptrs[i]) continue;
        if (!ball_ok((uintptr_t)ptrs[i], &b)) return 0;
        if (b.id < 0 || b.id > 15 || seen[b.id]) return 0;
        seen[b.id] = 1;
        n++;
    }
    if (n < 3) return 0;   /* potted balls are NULL slots */

    /* The cue ball must be IN PLAY.  A rack array left over from a finished
     * match still reads perfectly -- its structs are not freed, they are just
     * dead -- so the only cheap way to tell a live rack from a stale one is
     * that the live one has a cue on the table.  Adopting a stale array is
     * exactly how the overlay ended up drawing a six-ball rack while a fresh
     * sixteen sat on the felt. */
    {
        int cue_live = 0;
        for (int i = 0; i < 16; i++) {
            HBall b;
            if (!ptrs[i]) continue;
            if (!ball_ok((uintptr_t)ptrs[i], &b)) continue;
            if (b.id == 0 && b.state == 1) cue_live = 1;
        }
        if (!cue_live) return 0;
    }
    *count_out = n;
    return 1;
}

/* Stops at the deadline (checked once per MB) and reports the resume address
 * in *cursor, so a multi-GB sweep can be spread over many loop iterations and
 * the discovery thread keeps publishing and logging while it runs. */
static uintptr_t scan_array_range(uintptr_t lo, uintptr_t hi, const char *tag,
                                  double deadline, uintptr_t *cursor)
{
    double t0 = now_s();
    uintptr_t a;
    unsigned it = 0;
    *cursor = lo;
    for (a = lo; a + 128 <= hi; ) {
        size_t n = (size_t)(hi - a);
        size_t run;
        ssize_t got;
        /* Check by iteration count, not by address: lo is not page-aligned, so
         * an address test would never fire and this would scan the whole heap
         * in one call, stalling the discovery thread. */
        if ((++it & 15u) == 0 && now_s() > deadline) break;
        if (n > sizeof(g_scratch)) n = sizeof(g_scratch);
        /* Skip what is swapped out instead of faulting it in. */
        run = resident_run(a, n);
        if (run < 128) {                     /* nothing hot in this window */
            a += 4096;
            continue;
        }
        got = read_some(a, g_scratch, run);
        if (got < 128) { a += 4096; continue; }
        for (size_t o = 0; o + 128 <= (size_t)got; o += 8) {
            int nz = 0, ok = 1;
            for (int k = 0; k < 16; k++) {
                uintptr_t v;
                memcpy(&v, g_scratch + o + k * 8, 8);
                if (!v) continue;
                if (!heap_ptr(v)) { ok = 0; break; }
                nz++;
            }
            if (!ok || nz < 6) continue;
            {
                int cnt = 0;
                uintptr_t cand = a + o;
                if (array_ok(cand, &cnt)) {
                    hud_log("scan: array=%p (%d balls, %s, %.2fs)",
                            (void *)cand, cnt, tag, now_s() - t0);
                    *cursor = hi;
                    return cand;
                }
            }
        }
        a += (uintptr_t)got;
        /* A hole in the middle of a chunk: back up so a candidate that
         * straddles the boundary is still read whole. */
        if ((size_t)got < n && a > lo + 120) a -= 120;
    }
    *cursor = a;
    return 0;
}

/* ---- whose balls are whose ------------------------------------------------ */

/* Eight-ball is not "pot anything": a legal shot hits your own group first and
 * the 8 goes last. The engine does not publish the assignment anywhere we can
 * reach (no per-ball owner field, no player record with a group), so it is
 * inferred from the table the same way game/clear_table.py does it: the group
 * with fewer balls left is the one being cleared. An open or undecidable table
 * (7-7 after the break, or an exact tie) keeps every ball eligible, because
 * either group is legal then. --group overrides the guess. */
static int group_of_id(int id)
{
    if (id >= 1 && id <= 7) return 1;
    if (id >= 9 && id <= 15) return 2;
    return 0;
}

static int g_sticky_group;   /* last strict inference, kept through ties */

static int pick_group(const HudSnap *s)
{
    int solids = 0, stripes = 0;

    if (g_cfg.group == 1 || g_cfg.group == 2) return (int)g_cfg.group;
    if (g_cfg.group == 3) return 0;
    for (int i = 0; i < 16; i++) {
        if (s->b[i].state != 1) continue;
        if (group_of_id(s->b[i].id) == 1) solids++;
        else if (group_of_id(s->b[i].id) == 2) stripes++;
    }
    /* A strict difference is the only trustworthy reading: the side with fewer
     * balls on the table is the one being cleared. Equal counts (7-7 after the
     * break, or 6-6) and a cleared group are ambiguous, so the previous answer
     * is kept instead of flipping the overlay from frame to frame. */
    if (solids == 7 && stripes == 7) {               /* open table: anything */
        g_sticky_group = 0;
        return 0;
    }
    if (solids > 0 && stripes > 0 && solids != stripes) {
        g_sticky_group = solids < stripes ? 1 : 2;
        return g_sticky_group;
    }
    /* A tie (6-6, 5-5) cannot be read from the counts, but the group was
     * decided earlier in this very rack: keep the last strict answer.  The old
     * code returned -1 here, which blanked the ghost line for the whole 6-6
     * stretch of a match.  The cache is cleared when the rack changes, so it
     * can never leak into the next match. */
    if (g_sticky_group == 1 || g_sticky_group == 2) return g_sticky_group;
    return -1;
}

/* Re-read the 16 ball objects on the render thread. The snapshot only refreshes
 * at the discovery loop's rate, which is far too coarse for a 60 Hz overlay:
 * rings lag behind the balls and step. Sixteen small reads per frame are
 * nothing, and every double is 8-byte aligned so a concurrent physics update
 * cannot tear one. */
void hud_refresh_balls(HudSnap *s)
{
    uintptr_t arr;

    if (!__atomic_load_n(&g_have_array, __ATOMIC_ACQUIRE)) return;
    arr = __atomic_load_n(&g_array, __ATOMIC_ACQUIRE);
    if (!arr) return;
    read_balls(arr, s);
}

/* ---- value hunt ---------------------------------------------------------- */

static volatile int g_hunt_on;
static double g_hunt_lo, g_hunt_hi;
static int    g_hunt_mode, g_hunt_max;
static int    g_hunt_map, g_hunt_hits;
static uintptr_t g_hunt_at;

void hud_hunt(HudHunt *req)
{
    if (!req || req->magic != HUD_HUNT_MAGIC) return;
    g_hunt_lo = req->lo;
    g_hunt_hi = req->hi;
    g_hunt_mode = (int)req->mode;
    g_hunt_max = (int)(req->max_hits ? req->max_hits : 64);
    if (g_hunt_max > 2048) g_hunt_max = 2048;
    g_hunt_map = 0;
    g_hunt_at = 0;
    g_hunt_hits = 0;
    __atomic_store_n(&g_hunt_on, 1, __ATOMIC_RELEASE);
    hud_log("hunt: start mode=%d range=[%.9f,%.9f] max=%d", g_hunt_mode,
            g_hunt_lo, g_hunt_hi, g_hunt_max);
}

/* One time slice of the hunt. Returns 1 while a hunt is in progress. */
static int hunt_poll(double deadline)
{
    HudMapPub m;

    if (!__atomic_load_n(&g_hunt_on, __ATOMIC_ACQUIRE)) return 0;
    while (hud_maps_iter(g_hunt_map, &m) == 0) {
        uintptr_t a;
        if (!(m.prot & 2) || (m.path && m.path[0] == '/') ||
            (m.end - m.start) < 0x1000) {
            g_hunt_map++;
            g_hunt_at = 0;
            continue;
        }
        for (a = g_hunt_at > m.start ? g_hunt_at : m.start; a + 8 <= m.end;
             a += sizeof(g_scratch)) {
            size_t n = (size_t)(m.end - a);
            ssize_t got;
            if (n > sizeof(g_scratch)) n = sizeof(g_scratch);
            got = read_some(a, g_scratch, n);
            if (got >= 8) {
                for (ssize_t o = 0; o + 8 <= got; o += 8) {
                    int hit = 0;
                    double v = 0.0;
                    if (g_hunt_mode == 1) {
                        float f;
                        memcpy(&f, g_scratch + o, 4);
                        v = (double)f;
                        hit = (v >= g_hunt_lo && v <= g_hunt_hi);
                    } else if (g_hunt_mode == 2) {
                        int32_t i32;
                        memcpy(&i32, g_scratch + o, 4);
                        v = (double)i32;
                        hit = (v >= g_hunt_lo && v <= g_hunt_hi);
                    } else {
                        memcpy(&v, g_scratch + o, 8);
                        hit = (v >= g_hunt_lo && v <= g_hunt_hi);
                    }
                    if (!hit) continue;
                    if (g_hunt_hits < g_hunt_max)
                        hud_log("hunt: %p = %.9f", (void *)(a + (uintptr_t)o), v);
                    g_hunt_hits++;
                }
            }
            if (now_s() > deadline) {
                g_hunt_at = a + (got > 0 ? (uintptr_t)got : sizeof(g_scratch));
                return 1;
            }
        }
        g_hunt_map++;
        g_hunt_at = 0;
    }
    hud_log("hunt: done hits=%d", g_hunt_hits);
    __atomic_store_n(&g_hunt_on, 0, __ATOMIC_RELEASE);
    return 1;
}

/* Resumable full-heap sweep. Budget is ~0.4 s per call so the discovery loop
 * keeps publishing the snapshot and writing status lines. */
static int       g_sweep_map = -1;   /* -1 = sweep not started */
static int       g_arena_only = 1;  /* first pass: libc arenas only */
static uintptr_t g_sweep_at;
static uintptr_t g_sweep_bytes;
/* The arena / near-table probes are the cheap way to find a new rack; they
 * only make sense once per match.  They used to be function-local statics that
 * nothing could reset, so after the first pass in a process they never ran
 * again and every new match paid a full top-down heap sweep. */
static int       g_sweep_announced, g_sweep_probe_done;
/* A completed pass that found nothing means there is no rack yet (the lobby,
 * the menu, an opponent's turn).  Sweeping again immediately just re-reads
 * hundreds of MB for the same answer -- and on a low-memory device that
 * paging is what starves the game. */
static double    g_sweep_wait;
/* Consecutive empty arena passes.  The arena pass is the one that matters: a
 * new match allocates its rack at the top of the newest libc arena, so the
 * top-down arena walk meets it after a few MB.  The full-heap pass does not:
 * on this device the writable anonymous mappings are 1.8 GB, which is minutes
 * of scanning, and the pass that started on the menu used to run to the end
 * before the arenas were looked at again -- so a match that started after it
 * never got a second cheap look and the HUD sat with no rack until the host
 * handed one over.  Retry the arenas first; pay for the full walk only after
 * several empty passes. */
static int       g_arena_miss;
#define ARENA_RETRIES 6
/* Best candidate seen in this pass.  The heap holds several blocks that look
 * like a rack array but hold a partial set of balls (one was 12 of 16, ids
 * 0-11 with four NULL slots), and the sweep met it before the real one.  Keep
 * the fullest and adopt it when the pass ends; a full sixteen is adopted on
 * sight. */
static uintptr_t g_best;
static int       g_best_n;

static int cand_consider(uintptr_t arr)
{
    int n = 0;
    if (!array_ok(arr, &n)) return 0;
    if (n > g_best_n) { g_best = arr; g_best_n = n; }
    return n >= 16;
}

/* Where the rack array lived last time. Every match allocates it from the same
 * arena, so the containing mapping is the first place worth looking and the
 * whole heap only has to be swept when that misses. */
static uintptr_t g_arena_lo, g_arena_hi;

/* Force the next poll to look for the rack array again.  A new match reuses
 * the heap, so the old array can keep answering with a dead rack; without this
 * the only recovery was restarting the game. */
void hud_scan_rescan(void)
{
    g_have_array = 0;
    g_array = 0;
    g_arr_table = 0;
    g_ncand = 0;
    g_sweep_map = -1;
    g_sweep_at = 0;
    g_sweep_bytes = 0;
    g_sweep_wait = 0.0;
    g_sweep_announced = 0;
    g_sweep_probe_done = 0;
    g_arena_only = 1;            /* a new rack: try the arenas first again */
    g_arena_miss = 0;
    g_best = 0;
    g_best_n = 0;
    g_sticky_group = 0;          /* a new rack decides its group from scratch */
    g_gm_map = -1;               /* and look for its gm from the start */
    g_gm_at = 0;
    g_gm_wait = 0.0;
    hud_log("scan: re-scan requested");
}

static void note_arena(uintptr_t arr)
{
    HudMapPub m;
    for (int i = 0; hud_maps_iter(i, &m) == 0; i++) {
        if (arr >= m.start && arr < m.end) {
            g_arena_lo = m.start;
            g_arena_hi = m.end;
            return;
        }
    }
}

/* ---- the chain from Table to the rack -------------------------------------
 *
 * The rack array is not an arbitrary heap object: the engine reaches it from
 * the Table it is handed on every step, so one solved match is enough to learn
 * the offset that points at it and every later match can follow the chain
 * instead of sweeping 260 MB of heap.  The offset is a layout constant of the
 * engine build, so it survives a table change (a new match); it is only
 * re-learned if following it stops producing a valid rack.
 * ------------------------------------------------------------------------- */
static int       g_arr_hop;          /* 0 unknown, 1 deref, 2 double deref */
static uintptr_t g_arr_off, g_arr_off2;

static void chain_learn(uintptr_t table, uintptr_t arr)
{
    unsigned char buf[0x4000], blk[0x400];

    if (!table || !arr || g_arr_hop) return;
    if (hud_read(table, buf, sizeof(buf)) != 0) return;

    for (size_t o = 0; o + 8 <= sizeof(buf); o += 8) {
        uintptr_t v;
        memcpy(&v, buf + o, 8);
        if (v != arr) continue;
        g_arr_hop = 1;
        g_arr_off = o;
        hud_log("scan: rack chain table+0x%zx -> array (no sweep next match)",
                o);
        return;
    }
    int tries = 0;
    for (size_t o = 0; o + 8 <= sizeof(buf); o += 8) {
        uintptr_t v;
        memcpy(&v, buf + o, 8);
        if (!heap_ptr(v) || v == arr) continue;
        if (++tries > 64) break;        /* bounded: never a sweep of our own */
        if (hud_read(v, blk, sizeof(blk)) != 0) continue;
        for (size_t p = 0; p + 8 <= sizeof(blk); p += 8) {
            uintptr_t w;
            memcpy(&w, blk + p, 8);
            if (w != arr) continue;
            g_arr_hop = 2;
            g_arr_off = o;
            g_arr_off2 = p;
            hud_log("scan: rack chain table+0x%zx -> +0x%zx -> array "
                    "(no sweep next match)", o, p);
            return;
        }
    }
    hud_log("scan: no table->rack chain in 16 KB, keeping the sweep");
}

/* Follow the learned chain.  Returns the array only when the rack behind it
 * still reads as a live rack, so a stale offset costs one bad read, not a
 * wrong snapshot. */
static uintptr_t chain_try(uintptr_t table, HudSnap *s)
{
    unsigned char b[8];
    uintptr_t v;

    if (!table || !g_arr_hop) return 0;
    if (hud_read(table + g_arr_off, b, 8) != 0) return 0;
    memcpy(&v, b, 8);
    if (g_arr_hop == 2) {
        if (!heap_ptr(v) || hud_read(v + g_arr_off2, b, 8) != 0) return 0;
        memcpy(&v, b, 8);
    }
    if (!heap_ptr(v)) return 0;
    if (read_balls(v, s) != 0) return 0;
    return v;
}

/* Walk the maps from the TOP down. The heap grows upwards, so the objects a new
 * match allocates -- the rack -- sit in the newest mappings. Going down finds it
 * after a few MB instead of after a gigabyte, which also keeps the sweep from
 * paging the whole heap in (that pressure is what got the process killed). */
static uintptr_t find_array(void)
{
    HudMapPub m;
    uintptr_t arr, cur;
    double deadline = now_s() + 0.15;

    if (now_s() < g_sweep_wait) return 0;

    if (!g_sweep_announced) {
        g_sweep_announced = 1;
        hud_log("scan: heap sweep start (%d maps)", hud_maps_count());
    }

    if (!g_sweep_probe_done) {
        g_sweep_probe_done = 1;
        if (g_arena_lo && g_arena_hi > g_arena_lo) {
            arr = scan_array_range(g_arena_lo, g_arena_hi, "arena", deadline, &cur);
            if (arr) return arr;
        }
        /* 4 MB around the previous match's rack: same bin, usually the same
         * pages, and it costs a fraction of a full pass. */
        if (g_prev_arr) {
            uintptr_t lo = g_prev_arr > (2u << 20) ? g_prev_arr - (2u << 20) : g_lo;
            uintptr_t hi = g_prev_arr + (2u << 20);
            arr = scan_array_range(lo, hi, "near last rack", deadline, &cur);
            if (arr) return arr;
        }
        if (g_table) {
            uintptr_t lo = g_table > (32u << 20) ? g_table - (32u << 20) : g_lo;
            uintptr_t hi = g_table + (32u << 20);
            arr = scan_array_range(lo, hi, "near table", deadline, &cur);
            if (arr) return arr;
        }
    }

    if (g_sweep_map < 0) g_sweep_map = hud_maps_count() - 1;
    while (g_sweep_map >= 0) {
        uintptr_t lo;
        if (hud_maps_iter(g_sweep_map, &m) != 0 ||
            !(m.prot & 2) || (m.path && m.path[0] == '/') ||
            (m.end - m.start) < 0x1000) {
            g_sweep_map--;
            g_sweep_at = 0;
            continue;
        }
        /* First pass: only libc's arenas.  Every rack this HUD has ever found
         * lived in one, and the newest allocation is at the top of the newest
         * arena -- so this turns the search from "6000 mappings" into "the
         * arenas, top down".  The rest of the heap is still swept afterwards,
         * just later. */
        if (g_arena_only &&
            !(m.path && strncmp(m.path, "[anon:libc_malloc", 17) == 0)) {
            g_sweep_map--;
            g_sweep_at = 0;
            continue;
        }
        lo = g_sweep_at > m.start ? g_sweep_at : m.start;
        arr = scan_array_range(lo, m.end, "heap", deadline, &cur);
        if (arr) {
            if (cand_consider(arr)) {
                g_best = 0;
                g_best_n = 0;
                g_sweep_map = -1;
                g_sweep_at = 0;
                return arr;
            }
            /* Keep looking: a fuller rack array may sit further down. */
            g_sweep_at = arr + 8;
            return 0;
        }
        if (cur < m.end) {
            g_sweep_at = cur;
            g_sweep_bytes += cur - lo;
            if (g_sweep_bytes > (256u << 20)) {
                hud_log("scan: array sweep %luMB...", (unsigned long)(g_sweep_bytes >> 20));
                g_sweep_bytes = 0;
            }
            return 0;
        }
        g_sweep_map--;
        g_sweep_at = 0;
        if (now_s() > deadline) return 0;
    }
    if (g_arena_only) {
        /* An empty arena pass means there is no rack *yet*.  Look again before
         * escalating: the rack a new match allocates lands at the top of the
         * newest arena, and the cheap probes (known arena, last rack, around
         * the table) are re-armed with it.  Escalating to the full heap walk
         * on the first miss is what left the HUD rackless when the menu was
         * swept at boot and the match began a minute later. */
        if (++g_arena_miss < ARENA_RETRIES) {
            g_sweep_map = -1;
            g_sweep_at = 0;
            g_sweep_probe_done = 0;     /* cheap probes first, then arenas */
            g_sweep_wait = now_s() + 2.0;
            hud_log("scan: arena pass %d empty, retrying", g_arena_miss);
            return 0;
        }
        /* Several empty passes: sweep everything else, once. */
        g_arena_miss = 0;
        g_arena_only = 0;
        g_sweep_map = hud_maps_count() - 1;
        g_sweep_at = 0;
        hud_log("scan: arena pass done, sweeping the rest of the heap");
        return 0;
    }
    g_sweep_map = -1;
    g_sweep_at = 0;
    g_sweep_bytes = 0;
    g_sweep_wait = now_s() + 5.0;
    /* A full walk found nothing.  The next look is the cheap one again: the
     * arena probe is where a new match's rack appears, and it costs a fraction
     * of another 1.8 GB pass. */
    g_arena_only = 1;
    g_sweep_probe_done = 0;
    g_arena_miss = 0;
    filter_miss();
    if (g_best) {
        uintptr_t r = g_best;
        int n = g_best_n;
        g_best = 0;
        g_best_n = 0;
        hud_log("scan: best rack candidate %p (%d balls)", (void *)r, n);
        return r;
    }
    hud_log("scan: array sweep done, no rack found (next pass in 5 s)");
    return 0;
}

/* ---- aim ----------------------------------------------------------------- */

/* The cue's multipliers live behind a pointer in the engine's globals, and
 * applyCueStatsForShot:aim:spin: rewrites them when the cue changes (measured:
 * 666 -> 828.85), so this is re-read every iteration rather than cached. */
static double read_mult(uintptr_t at, double fallback)
{
    uint64_t p = 0;
    double v = 0.0;

    if (!at) return fallback;
    if (hud_read(at, &p, 8) != 0 || !p) return fallback;
    if (hud_read((uintptr_t)p, &v, 8) != 0) return fallback;
    if (!(v > 0.0 && v < 1e6)) return fallback;      /* also rejects NaN */
    return v;
}

static int read_aim(HudSnap *s)
{
    uint64_t table = 0, shot = 0, english = 0, holder = 0, backref = 0;
    double power = 0.0, aim = 0.0, ex = 0.0, ey = 0.0;
    double k = 0.0, ks = 0.0;
    /* Last good multipliers.  A single failed read used to fall back to the
     * compiled-in 666, which changes the sim key and rebuilds the preview at
     * the wrong power for that frame. */
    static double k_last = 666.0, ks_last = 0.3793103530489165;

    if (!g_have_gm) return -1;
    if (hud_read(g_gm + HUD_GM_TABLE, &table, 8) != 0) return -1;
    if (hud_read(g_gm + HUD_GM_SHOT, &shot, 8) != 0) return -1;
    if (hud_read(g_gm + HUD_GM_ENGLISH, &english, 8) != 0) english = 0;
    if (!shot) return -1;
    if (hud_read(shot + HUD_SHOT_HOLDER, &holder, 8) != 0) return -1;
    if (hud_read(shot + HUD_SHOT_POWER_RAW, &power, 8) != 0) return -1;
    if (holder && hud_read(holder + HUD_HOLDER_AIM, &aim, 8) != 0) aim = 0.0;
    /* The holder names the Table it belongs to; a holder that does not point
     * back at this Table is a different (stale) shot object. */
    if (holder) (void)hud_read(holder + HUD_HOLDER_BACKREF, &backref, 8);
    if (english) {
        double ev[2];
        if (hud_read(english + HUD_ENGLISH_VAL, ev, 16) == 0) { ex = ev[0]; ey = ev[1]; }
    }
    k = read_mult(g_base + HUD_K_BASE_OFF, k_last);
    ks = read_mult(g_base + HUD_K_SPIN_OFF, ks_last);
    if (k > 100.0 && k < 5000.0) k_last = k;
    if (ks > 0.0 && ks < 100.0) ks_last = ks;

    g_table = (uintptr_t)table;
    g_shot = (uintptr_t)shot;
    g_holder = (uintptr_t)holder;
    g_english = (uintptr_t)english;

    if (!(power >= 0.0 && power <= 1.5)) power = 0.0;
    /* A 0-rad aim is legal (straight along +x), so the test is a range test on
     * a holder that belongs to this table -- not "aim != 0". */
    s->have_aim = (holder && backref == table && aim > -7.0 && aim < 7.0) ? 1 : 0;
    if (!s->have_aim) aim = 0.0;
    s->aim_rad = aim;
    s->power_raw = power;
    s->ex = ex;
    s->ey = ey;
    s->k_base = k_last;
    s->k_spin = ks_last;
    s->table = table;
    return 0;
}

/* ---- thread -------------------------------------------------------------- */

/* The rack array, handed over by a hardware-breakpoint capture on the host.
 *
 * /data/local/tmp is 0771 shell:shell -- traversable by the app, not listable --
 * and hud.mode already proves the app can open a file there by name.  The host
 * writes the address rdwatch read out of x8 at the ball fetch; the engine module
 * is never touched, so this is the capture that cannot trip the integrity check.
 * The payload treats it like any other candidate: read_balls must find 16 live
 * ball pointers, or it is ignored. */
#define HUD_ARRAY_FILE "/data/local/tmp/hud.array"

static uintptr_t array_file_read(void)
{
    char buf[64];
    int fd, n;

    fd = open(HUD_ARRAY_FILE, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    n = (int)read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    return (uintptr_t)strtoull(buf, NULL, 16);
}

static void *discovery(void *arg)
{
    double t_verify = 0.0, t_kill = 0.0, t_stat = 0.0, t_maps = 0.0;
    (void)arg;

    /* Yield to the game, always.  This thread reads the whole heap looking for
     * the rack; on a phone that is already short of memory that paging can
     * starve the app's own threads, and the game runs a watchdog that calls
     * System.exit when a response takes too long ("RTM: KILL - Response time
     * too high").  nice 10 keeps the discovery work strictly behind the game. */
    setpriority(PRIO_PROCESS, 0, 10);

    hud_maps_refresh();
    update_window();
    g_base = hud_engine_base();
    hud_log("scan: base=%p", (void *)g_base);
    if (!g_base) g_base = (uintptr_t)g_cfg.engine_base;

    if (g_cfg.gm && validate_gm((uintptr_t)g_cfg.gm, g_base)) {
        g_gm = (uintptr_t)g_cfg.gm;
        g_have_gm = 1;
        hud_log("scan: gm=%p (from host)", (void *)g_gm);
    }
    if (g_cfg.array && array_ok((uintptr_t)g_cfg.array, &(int){0})) {
        g_array = (uintptr_t)g_cfg.array;
        g_have_array = 1;
        g_arr_table = g_table;      /* 0 until read_aim has run; adopted below */
        hud_log("scan: array=%p (from host)", (void *)g_array);
    }

    t_verify = now_s();
    while (!g_stop) {
        HudSnap s;
        memset(&s, 0, sizeof(s));

        /* The heap keeps growing: a long match allocates past the window this
         * thread measured at boot, and heap_ptr() then rejects perfectly good
         * ball pointers (the array "goes stale" for no reason).  Re-read the
         * map table every 10 s -- it is a 2 MB read at most, and the cost is
         * paid by this nice'd thread, not by the game. */
        if (now_s() - t_maps > 10.0) {
            hud_maps_refresh();
            update_window();
            t_maps = now_s();
        }

        /* A hunt owns the thread while it runs: it is a debug aid and the game
         * state it is looking for must not be disturbed by our own scanning. */
        if (hunt_poll(now_s() + 0.4)) {
            usleep(20 * 1000);
            continue;
        }

        /* Retry at most every 5 s: a miss walks the whole heap. */
        if (hud_hook_tier() == 0 && now_s() - t_verify > 5.0) {
            hud_hook_install();
            t_verify = now_s();
        }

        /* --flags 8: take the rack from the engine's own fetch instead of
         * sweeping for it.  Installed once, and only if the instruction at the
         * documented offset really is the documented instruction. */
        if ((g_cfg.flags & 8u) && g_base && !g_fetch_tried) {
            g_fetch_tried = 1;
            hud_hook_fetch_install(g_base + HUD_FETCH_OFF);
        }

        if (!g_have_gm && g_base) {
            g_gm = scan_gm(g_base, 0.4);
            if (g_gm) {
                g_have_gm = 1;
                g_cfg.gm = g_gm;
            }
        }
        if (g_have_gm) {
            if (read_aim(&s) != 0) {
                g_have_gm = 0;
                g_gm = 0;
            } else {
                s.gm = g_gm;
                s.have_gm = 1;
            }
        }
        /* A new match gets a new Table.  The rack array we adopted belongs to
         * the old one, and its structs keep answering with a dead rack -- so
         * drop it and let the sweep find the live one.
         *
         * g_arr_table is cleared by the rescan and re-learned on the next
         * iteration, NOT here: the array is adopted further down this same
         * loop body, so updating the table before the adoption left it holding
         * the old Table, and the next iteration dropped the array it had just
         * found -- a rescan every other poll, forever. */
        if (g_have_gm && s.have_gm && g_have_array && s.table &&
            g_arr_table && s.table != g_arr_table) {
            hud_log("scan: table changed, re-scanning for the rack");
            /* Full reset, not just the array: the sweep cursor and the
             * cheap arena probe belong to the old match too. */
            hud_scan_rescan();
        }
        /* A host-supplied array has no Table yet (read_aim had not run when it
         * was taken); learn it on the first iteration so a later match change
         * still invalidates the array. */
        if (g_have_array && !g_arr_table && s.table) g_arr_table = s.table;

        if (g_have_gm) {
            /* The fetch hook hands us the array the engine is dereferencing
             * right now: no scan, no heuristic, and it is the live rack by
             * construction. */
            /* A host capture (game/hud_array.py) drops the address here once a
             * second.  Only adopted when there is nothing better: a stale line
             * from the last match fails read_balls and costs one second. */
            if (!g_have_array && now_s() - g_t_file > 1.0) {
                uintptr_t a;
                g_t_file = now_s();
                a = array_file_read();
                if (a && a != g_array && read_balls(a, &s) == 0) {
                    g_array = a;
                    g_have_array = 1;
                    g_arr_table = s.table;
                    hud_log("scan: array=%p (hud.array)", (void *)a);
                }
            }
            if (!g_have_array) {
                uintptr_t a = hud_fetch_array();
                if (a && read_balls(a, &s) == 0) {
                    g_array = a;
                    g_have_array = 1;
                    g_arr_table = s.table;
                    hud_log("scan: array=%p (fetch hook)", (void *)a);
                }
            }
            /* One validation before any scan: the rack of the last match is
             * usually the same allocation, freed and handed back. */
            if (!g_have_array && g_prev_arr && read_balls(g_prev_arr, &s) == 0) {
                g_array = g_prev_arr;
                g_have_array = 1;
                g_arr_table = s.table;
                hud_log("scan: array=%p (same as last match)", (void *)g_array);
            }
            /* A learned chain costs two reads and beats every sweep. */
            if (!g_have_array && s.table) {
                HudSnap tmp;
                uintptr_t a = chain_try(s.table, &tmp);
                if (a) {
                    g_array = a;
                    g_have_array = 1;
                    g_arr_table = s.table;
                    hud_log("scan: array=%p (chain table+0x%zx)",
                            (void *)a, g_arr_off);
                }
            }
            if (!g_have_array) {
                int i;
                for (i = 0; i < g_ncand; i++) {
                    if (read_balls(g_cand[i], &s) == 0) {
                        g_array = g_cand[i];
                        g_have_array = 1;
                        g_arr_table = s.table;
                        hud_log("scan: array=%p (candidate %d live)", (void *)g_array, i);
                        break;
                    }
                }
                if (!g_have_array) {
                    uintptr_t a = find_array();
                    if (a) {
                        int seen = 0;
                        for (i = 0; i < g_ncand; i++) if (g_cand[i] == a) seen = 1;
                        if (!seen) {
                            if (g_ncand < MAX_CAND) g_cand[g_ncand++] = a;
                            else g_cand[MAX_CAND - 1] = a;
                        }
                        if (read_balls(a, &s) == 0) {
                            int cue_live = 0;
                            for (i = 0; i < 16; i++)
                                if (s.b[i].id == 0 && s.b[i].state == 1) cue_live = 1;
                            g_array = a;
                            g_have_array = 1;
                            g_arr_table = s.table;
                            note_arena(a);
                            hud_log("scan: rack adopted n=%d cue_live=%d", s.n, cue_live);
                        } else {
                            hud_log("scan: array=%p vanished before use (cand=%d)",
                                    (void *)a, g_ncand);
                        }
                    }
                }
            }
            /* Whatever route produced the array -- host file, hardware
             * capture, fetch hook, last match, learned chain, sweep -- teach
             * the chain from it.  Learning only inside the sweep branch meant
             * a host-captured rack (the normal way in) never taught the chain,
             * so every later match paid for a full heap scan that this device
             * cannot afford: 1.9 GB of writable mappings, minutes per pass. */
            if (g_have_array) {
                g_cfg.array = g_array;
                g_prev_arr = g_array;
                if (s.table) chain_learn(s.table, g_array);
            }
            if (g_have_array) {
                if (read_balls(g_array, &s) != 0) {
                    hud_log("scan: array=%p stale, retrying candidates", (void *)g_array);
                    g_have_array = 0;
                    g_array = 0;
                }
            }
            s.array = g_array;
            s.have_array = g_have_array;
            s.my_group = g_have_array ? pick_group(&s) : 0;
            if (g_have_array && s.my_group != g_last_group) {
                int solids = 0, stripes = 0;
                for (int i = 0; i < 16; i++) {
                    if (s.b[i].state != 1) continue;
                    if (group_of_id(s.b[i].id) == 1) solids++;
                    else if (group_of_id(s.b[i].id) == 2) stripes++;
                }
                g_last_group = s.my_group;
                hud_log("group: %s (solids %d stripes %d, cfg %u)",
                        s.my_group == 1 ? "solids" :
                        s.my_group == 2 ? "stripes" :
                        s.my_group == 0 ? "all/open" : "unknown -> no ghost line",
                        solids, stripes, g_cfg.group);
            }
            s.cue_ok = 0;
            for (int i = 0; i < 16; i++)
                if (s.b[i].id == 0 && s.b[i].state == 1) s.cue_ok = 1;
            {
                int32_t id[16], st[16];
                double bx[16], by[16];
                for (int i = 0; i < 16; i++) {
                    id[i] = s.b[i].id;
                    st[i] = s.b[i].state;
                    bx[i] = s.b[i].x;
                    by[i] = s.b[i].y;
                }
                s.rack = hud_digest_balls(id, st, bx, by, 16);
            }
            publish(&s);
            /* One sim at a time, on this thread: the render thread holds GL
             * state and must never be the one that forks. */
            hud_sim_poll(&s);
        } else {
            /* No gm: the match ended, or the game is in a menu.  Publish the
             * loss -- the snapshot reader treats have_gm=0 as "nothing to
             * draw".  Without this the render thread kept the last good
             * snapshot forever and drew a rack that no longer existed. */
            publish(&s);
            hud_sim_poll(&s);
        }

        /* Give a fresh hook a long grace period: the game spends ~20 s on its
         * splash and only then creates the GL context that swaps. */
        if (hud_frame_count() == 0 && now_s() - t_verify > 20.0 && hud_hook_tier() == 1) {
            hud_log("scan: tier A never fired, escalating");
            hud_hook_escalate();
            t_verify = now_s();
        }
        if (now_s() - t_kill > 1.0) {
            hud_hook_set_enabled(!hud_kill_switch());
            hud_mode_refresh();
            t_kill = now_s();
        }
        if (now_s() - t_stat > 5.0) {
            HudSnap pv;
            int ok = hud_snapshot_read(&pv);
            hud_log("scan: tier=%d frames=%u gm=%p array=%p slots=%d slot0=%p",
                    hud_hook_tier(), hud_frame_count(), (void *)g_gm,
                    (void *)g_array, hud_hook_slots(), hud_hook_slot0());
            hud_log("snap: ok=%d havegm=%d havearr=%d n=%d b0=%.2f,%.2f,s%d "
                    "aim=%.3f pw=%.3f", ok, pv.have_gm, pv.have_array, pv.n,
                    pv.b[0].x, pv.b[0].y, pv.b[0].state, pv.aim_rad, pv.power_raw);
            t_stat = now_s();
        }
        /* The render thread reads ball positions itself now; this loop only
         * refreshes the slow state (gm, aim, group) and is the clock the sim
         * debounce counts in, so its period is directly felt as lag: 8 ms
         * makes two stable polls cost 16 ms instead of 40. */
        usleep(8 * 1000);
    }
    return NULL;
}

void hud_scan_start(const HudCfg *cfg)
{
    pthread_t th;
    /* hud_boot and the per-frame kick can both get here, from different
     * threads.  Claim the slot atomically, or two discovery threads run and
     * every rack is simulated twice. */
    if (__atomic_exchange_n(&g_started, 1, __ATOMIC_ACQ_REL)) return;
    if (cfg) g_cfg = *cfg;
    if (pthread_create(&th, NULL, discovery, NULL) == 0) {
        pthread_detach(th);
    } else {
        __atomic_store_n(&g_started, 0, __ATOMIC_RELEASE);
        /* Leave g_started clear so hud_scan_kick() retries from the next
         * swap.  It used to be set before the call, so one EAGAIN at boot
         * meant the overlay never ran at all.  Throttle the log: the kick is
         * per frame, and a persistent failure must not write 60 lines a
         * second. */
        static double t_retry;
        double now = now_s();
        if (now - t_retry > 2.0) {
            t_retry = now;
            hud_log("scan: pthread_create failed, retrying");
        }
    }
}

void hud_scan_stop(void) { g_stop = 1; }
