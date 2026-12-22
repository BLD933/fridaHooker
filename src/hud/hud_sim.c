/* hud_sim.c -- run the game's own step() on cloned balls, in-process.
 *
 * WHY THIS EXISTS.  The geometric solver is a hypothesis: it knows the ghost
 * ball and the pocket line, but not what the cushions, the cut-induced
 * curvature or the spin actually do.  The engine knows.  src/step_loop_payload.c
 * is the proven way to ask it: copy the 16 ball structs, fork, and let the child
 * swap clone pointers into the live array and call step() until the rack rests.
 * That file is compiled into this image, so the HUD and the host-side verifier
 * run one implementation of the idea, not two.
 *
 * WHY THE DISCOVERY THREAD.  The render thread runs inside eglSwapBuffers and
 * very likely holds the engine's scene-graph locks; a child forked from it that
 * then pots a ball (which re-parents ball+0x18 and edits the scene graph) is the
 * most likely deadlock in the system.  The discovery thread holds no GL lock and
 * allocates nothing between reading the structs and the clone.
 *
 * WHY A HEARTBEAT.  The payload clones with a raw SYS_clone, which bypasses
 * bionic's atfork handlers, so a child can inherit a malloc lock another thread
 * held at that instant.  The child writes its tick count to shm+4 as it goes; a
 * count that stops moving for 250 ms means a dead child, and it is killed.
 */
#define _GNU_SOURCE
#include "hud.h"

#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* ---- the payload, compiled in -------------------------------------------- */

/* Layout shared with src/step_loop_payload.c.  The record ring lives at
 * TRACE_OFF in the child's MAP_SHARED page: one [x, y] per ball per tick. */
#define SIM_NBALLS      16
#define SIM_BALL        0x180
#define SIM_TRACE_OFF   (16 + SIM_NBALLS * SIM_BALL)
#define SIM_TRACE_REC   16
#define SIM_TRACE_TICKS 1024

/* The ball struct's tail fields moved +8 on build 4064; these must track
 * hud.h's HUD_BALL_STATE / HUD_BALL_ID.  Kept as locals because the sim works
 * on raw byte blocks rather than the parsed HBall. */
#define SIM_STATE_OFF   HUD_BALL_STATE
#define SIM_ID_OFF      HUD_BALL_ID
#define SIM_POS_OFF     0x20
#define SIM_VEL_OFF     0x30
#define SIM_SPIN_OFF    0x48

extern int step_loop_forked_detached(unsigned long table,
                                     void (*step)(unsigned long, void *, int),
                                     unsigned char *ctx, unsigned long clones,
                                     unsigned long *array, int ticks,
                                     unsigned long dt_bits, unsigned long *out);
extern int step_loop_release(unsigned long *out);
extern int step_loop_server_start(unsigned long table,
                                  void (*step)(unsigned long, void *, int),
                                  unsigned long *out);
extern int step_loop_server_submit(unsigned long shm_addr,
                                   const unsigned char *block,
                                   unsigned long array, double dt, int ticks);
extern int step_loop_abort(unsigned long shm_addr);

/* ---- big-core pinning -----------------------------------------------------
 * The sim child is pure compute; if the scheduler parks it on a LITTLE core
 * every tick costs roughly twice as long.  Detect the fastest cluster once
 * from sysfs (the payload itself must stay libc-free), then pin every child
 * to it right after the fork, from the parent, via its pid.  Only CPUs the
 * process is already allowed on are considered, so a restricted cpuset
 * cannot make the call fail. */
static cpu_set_t g_bigset;
static int g_bigset_ok;

static void bigset_init(void)
{
    cpu_set_t allowed;
    static long freq[CPU_SETSIZE];
    long best = 0;
    int c, any = 0;

    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0)
        return;
    for (c = 0; c < CPU_SETSIZE; c++) {
        char p[96], buf[32];
        FILE *f;
        if (!CPU_ISSET(c, &allowed))
            continue;
        snprintf(p, sizeof p,
                 "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", c);
        f = fopen(p, "r");
        if (f) {
            if (fgets(buf, sizeof buf, f))
                freq[c] = atol(buf);
            fclose(f);
        }
        if (freq[c] > best)
            best = freq[c];
        any = 1;
    }
    if (!any || best <= 0)
        return;
    CPU_ZERO(&g_bigset);
    for (c = 0; c < CPU_SETSIZE; c++)
        if (CPU_ISSET(c, &allowed) && freq[c] >= best - best / 8)
            CPU_SET(c, &g_bigset);          /* within ~12% of the fastest */
    g_bigset_ok = 1;
}

static void pin_pid(unsigned long pid)
{
    if (!g_bigset_ok) {
        bigset_init();
        if (g_bigset_ok) {
            char lst[128];
            int n = 0, w = 0;
            for (int c = 0; c < CPU_SETSIZE && w < (int)sizeof lst - 2; c++)
                if (CPU_ISSET(c, &g_bigset) && n++ < 8)
                    w += snprintf(lst + w, sizeof lst - w, "%s%d",
                                  w ? "," : "", c);
            hud_log("sim: pinning children to cpu %s", lst);
        }
    }
    if (g_bigset_ok)
        sched_setaffinity((pid_t)pid, sizeof(g_bigset), &g_bigset);
}

/* Same contract as step_loop_forked_detached; pins the child on success. */
static int sim_fork_detached(unsigned long table,
                             void (*step)(unsigned long, void *, int),
                             unsigned char *ctx, unsigned long clones,
                             unsigned long *array, int ticks,
                             unsigned long dt_bits, unsigned long *out)
{
    int rc = step_loop_forked_detached(table, step, ctx, clones, array,
                                       ticks, dt_bits, out);
    if (rc == 0 && out[1])
        pin_pid(out[1]);
    return rc;
}

/* clones followed by the timestep context */
#define SIM_BLOCK_BYTES (SIM_NBALLS * SIM_BALL)
static unsigned char g_block[SIM_BLOCK_BYTES + 0x40] __attribute__((aligned(64)));
#define SIM_CTX (g_block + SIM_BLOCK_BYTES)

static unsigned long g_hdr[2];               /* [shared page, child pid] */
/* Probe-local fork handles.  Probes must NEVER use g_hdr: with the persistent
 * server trusted, g_hdr is the LIVE server page, and a probe that releases it
 * murders the server under the poll loop (and races it from the render
 * thread).  Probes fork into probe_hdr and release that. */
static unsigned long probe_hdr[2];
static volatile unsigned char *g_shm;

static uintptr_t g_step;                     /* absolute step() */
static double    g_dt = 1.0 / 60.0;
/* Preview sims always run at dt=1/30: probe P4 proved it byte-identical to
 * 1/60 (the engine sub-steps internally), and it halves their wall time.
 * Verdict sims keep g_dt so the user-facing precision choice still applies. */
static double    g_run_dt;               /* dt of the sim being built; 0 = g_dt */
static int       g_last_build_rc;        /* build()'s verdict, for the failure policy */

static volatile int g_probe_req;             /* set by hud_sim_probe() */
static volatile int g_probe_render;          /* P3: clone once from render thread */

/* ---- published trace ------------------------------------------------------ */

static HTrace g_trace;
static volatile uint32_t g_tseq;

int hud_trace_read(HTrace *out)
{
    for (int i = 0; i < 4; i++) {
        uint32_t s1 = __atomic_load_n(&g_tseq, __ATOMIC_ACQUIRE);
        if (s1 & 1) continue;
        memcpy(out, &g_trace, sizeof(*out));
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&g_tseq, __ATOMIC_RELAXED) == s1)
            return out->key ? 0 : -1;
    }
    return -1;
}

static void trace_publish(const HTrace *t)
{
    uint32_t seq = g_tseq;

    __atomic_store_n(&g_tseq, seq + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    memcpy(&g_trace, t, sizeof(*t));
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&g_tseq, seq + 2, __ATOMIC_RELAXED);
}

/* ---- mode ----------------------------------------------------------------- */

static int g_mode = HUD_MODE_SOLVER;

int  hud_mode(void) { return g_mode; }
void hud_mode_set(int m) { g_mode = m; }

/* Tokens, any combination, case-insensitive.  "both" is the engine preview plus
 * the verdict (the two things this file adds); "all" also keeps the ghost line. */
static int mode_from_text(const char *buf)
{
    int m = 0;

    for (const char *p = buf; *p; ) {
        char tok[16];
        int n = 0;
        while (*p == ' ' || *p == '\t' || *p == ',' || *p == '\n' || *p == '\r') p++;
        while (*p && *p != ' ' && *p != '\t' && *p != ',' && *p != '\n' &&
               *p != '\r' && n < (int)sizeof(tok) - 1) {
            char c = *p++;
            tok[n++] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
        }
        tok[n] = 0;
        if (!n) continue;
        if (!strcmp(tok, "off") || !strcmp(tok, "none")) m = 0;
        else if (!strcmp(tok, "solver") || !strcmp(tok, "ghost")) m |= HUD_MODE_SOLVER;
        else if (!strcmp(tok, "path") || !strcmp(tok, "preview")) m |= HUD_MODE_PATH;
        else if (!strcmp(tok, "verdict")) m |= HUD_MODE_VERDICT;
        else if (!strcmp(tok, "engine")) m |= HUD_MODE_ENGINE;
        else if (!strcmp(tok, "both")) m |= HUD_MODE_ENGINE;
        else if (!strcmp(tok, "all")) m |= HUD_MODE_SOLVER | HUD_MODE_ENGINE;
        else if (!strcmp(tok, "fast")) ;           /* handled by hud_mode_refresh */
        else hud_log("mode: unknown token '%s'", tok);
    }
    return m;
}

/* A standalone "probe" line re-arms the fork probe without touching the draw
 * mode; it is the way to repeat M1 after the ball array has been found. */
static int buf_is_only(const char *buf, int n, const char *word)
{
    int i = 0, j = 0;
    char tmp[96];
    while (i < n && (buf[i] == 32 || buf[i] == 9 || buf[i] == 10 || buf[i] == 13)) i++;
    while (i < n && buf[i] && buf[i] != 10) tmp[j++] = buf[i++];
    tmp[j] = 0;
    return !strcmp(tmp, word);
}
void hud_mode_refresh(void)
{
    char path[224];
    char buf[96];
    int fd, n;

    /* See hud_log.c: control files live in /data/local/tmp so root can write
     * them (the app's data dir is not writable by root on this build). */
    snprintf(path, sizeof(path), "/data/local/tmp/hud.mode");
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;                       /* no file: keep the mode we have */
    n = (int)read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return;
    buf[n] = 0;
    {
        /* The one-shot unlink of the probe token never works here (the app
         * cannot write /data/local/tmp), so an unchanged file must not
         * re-fire it.  Act only on content the file has not shown before.
         * Re-running a probe = write new content, e.g. "probe2". */
        static char seen[96];
        static int have;
        if (have && n < (int)sizeof(seen) && memcmp(seen, buf, n + 1) == 0)
            return;
        if (n < (int)sizeof(seen)) {
            memcpy(seen, buf, n + 1);
            have = 1;
        }
    }
    if (buf_is_only(buf, n, "probe")) {
        g_probe_req = 1;
        hud_log("mode: probe re-armed");
        unlink(path);              /* one-shot: do not re-arm every second */
        return;
    }
    if (buf_is_only(buf, n, "rescan")) {
        hud_scan_rescan();
        unlink(path);
        return;
    }
    {
        int m = mode_from_text(buf);
        if (m != g_mode) {
            g_mode = m;
            hud_log("mode: %s%s%s", (m & HUD_MODE_SOLVER) ? "solver " : "",
                    (m & HUD_MODE_PATH) ? "path " : "",
                    (m & HUD_MODE_VERDICT) ? "verdict" : "");
            if (!(m & HUD_MODE_SOLVER) && !(m & HUD_MODE_ENGINE)) hud_log("mode: rings only");
        }
    }
    /* "fast" in the mode file halves the physics tick (dt=1/30).  Only enable
     * it after the probe's P4 stage shows acceptable deviation vs 1/60. */
    {
        static int fast_on;
        if (strstr(buf, "fast")) {
            if (!fast_on) {
                g_dt = 1.0 / 30.0;
                fast_on = 1;
                hud_log("mode: dt=1/30 (fast)");
            }
        } else if (fast_on) {
            g_dt = 1.0 / 60.0;
            fast_on = 0;
            hud_log("mode: dt=1/60");
        }
    }
}

/* ---- helpers --------------------------------------------------------------- */

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static int32_t ld_i32(const unsigned char *p)
{
    int32_t v;
    memcpy(&v, p, 4);
    return v;
}

static double ld_f64(const unsigned char *p)
{
    double v;
    memcpy(&v, p, 8);
    return v;
}

static void st_f64(unsigned char *p, double v) { memcpy(p, &v, 8); }
static void st_i32(unsigned char *p, int32_t v) { memcpy(p, &v, 4); }

void hud_sim_set_step(uintptr_t step) { g_step = step; }

/* The engine's own prologue, as predict_shot.find_step_and_fetch scans for it.
 * Only a fallback: the host passes the absolute address in HudCfg. */
static uintptr_t scan_step(uintptr_t base)
{
    unsigned char body[0x600];
    uintptr_t at = base + 0x3A94DD4u;

    if (!base) return 0;
    if (hud_read(at, body, sizeof(body)) != 0) return 0;
    for (size_t off = 0; off + 4 <= sizeof(body); off += 4) {
        uint32_t w;
        memcpy(&w, body + off, 4);
        if (w == 0xa9bd7bfdu) {              /* stp x29, x30, [sp, #-N]! */
            hud_log("sim: step=%p (prologue scan)", (void *)(at + off));
            return at + off;
        }
    }
    hud_log("sim: no step prologue near %p", (void *)at);
    return 0;
}

/* ---- the request ----------------------------------------------------------- */

typedef struct {
    uint64_t rack;
    int32_t  kind;      /* 0 preview, 1 verdict */
    int32_t  cand;      /* which ranked candidate (verdict only) */
    int32_t  target;
    int32_t  pocket;
    int32_t  qux, quy;  /* direction, quantised to 0.0005 */
    int32_t  qraw;      /* raw power, quantised to 0.001 */
    int32_t  qex, qey;  /* english, quantised to 0.02 */
    int32_t  qk;        /* k_base, quantised to 0.1 */
} HSimKey;

static int key_eq(const HSimKey *a, const HSimKey *b) { return memcmp(a, b, sizeof(*a)) == 0; }



static int32_t q(double v, double scale)
{
    double s = v * scale;
    return (int32_t)(s < 0 ? s - 0.5 : s + 0.5);
}

/* The gauge reaches full speed before raw==1.  Measured on a real shot: the
 * game fired with the gauge at 1.000 while our last sample read 0.991, and the
 * cue still left at 868.9 == k (audit vpred=784.2 vact=868.9, aimdot=1.000).
 * v = k(1-sqrt(1-raw)) has an infinite slope at 1, so that 0.9% sampling lag
 * costs 11% of the speed -- which is exactly the "accuracy falls apart at full
 * power" report.  Treat the top quantisation step as max: the preview then
 * simulates the shot the game is about to take, and gauge jitter in that last
 * step can no longer rebuild it at a different power. */
static double raw_snap(double raw)
{
    if (raw >= 0.985) return 1.0;
    if (raw < 0.0) return 0.0;
    return raw;
}

static void key_from(const HudSnap *s, int kind, int cand, const HSol *c,
                     double ux, double uy, double raw, HSimKey *k)
{
    memset(k, 0, sizeof(*k));
    k->rack = s->rack;
    k->kind = kind;
    k->cand = cand;
    k->target = c ? c->target : -1;
    k->pocket = c ? c->pocket : -1;
    k->qux = q(ux, 700.0);                 /* ~0.08 degree steps */
    k->quy = q(uy, 700.0);
    /* 0.001 steps.  At 0.01 a held stick could sit half a step from the line
     * that was drawn for it: near raw=0.8 that is 1% of the launch speed,
     * which the rack then amplifies into several units of final error. */
    k->qraw = q(raw_snap(raw), 1000.0);
    k->qex = q(s->ex, 50.0);
    k->qey = q(s->ey, 50.0);
    k->qk = q(s->k_base, 10.0);
}

/* ---- the state machine ------------------------------------------------------ */

enum { S_IDLE = 0, S_RUNNING = 1 };

static struct {
    int      state;
    HSimKey  key;
    HSimKey  done[8];          /* completed sims: never re-run one of these.
                                * A single slot restarts the candidate cycle
                                * every wrap (0,1,2 -> reset -> 0 differs from
                                * the last entry only). */
    int      stable;            /* iterations the key has been unchanged */
    double   t_start, t_next;
    double   cur_raw;           /* raw power of the sim in flight (servo gauge) */
    int      fails;
    int      hb_last, hb_same;
    double   t_hb;
    int      kind, cand, target, pocket;
    HSol     cands[3];
    int      ncand;
    int      parked[16], nparked;
    /* Snapshot of the block THIS sim was built from.  The verdict lanes rebuild
     * g_block and g_sim.parked while a preview is in flight, so harvest cannot
     * read them: it would label the preview's paths with another shot's ids. */
    int      pv_ids[16], pv_parked[16], pv_nparked, pv_cue_slot;
    uint64_t rack;
    int      done_n;
    /* Keys whose run wedged inside the engine.  A wedged child is abandoned,
     * never killed, and the same shot would wedge the next child at the same
     * tick, so the key is retired instead of retried. */
    HSimKey  bad[4];
    int      bad_n;
    double   raw_boost;        /* verdict servo: extra power on top of c->raw */
    double   last_pull;        /* last power the player actually pulled */
    int      predictive;       /* current sim uses an assumed power */
} g_sim;

static void sim_done_add(const HSimKey *k)
{
    g_sim.done[g_sim.done_n % 8] = *k;
    g_sim.done_n++;
}

static int sim_done_has(const HSimKey *k)
{
    for (int i = 0; i < 8 && i < g_sim.done_n; i++)
        if (key_eq(k, &g_sim.done[i])) return 1;
    return 0;
}

static void sim_bad_add(const HSimKey *k)
{
    g_sim.bad[g_sim.bad_n % 4] = *k;
    g_sim.bad_n++;
}

static int sim_bad_has(const HSimKey *k)
{
    for (int i = 0; i < 4 && i < g_sim.bad_n; i++)
        if (key_eq(k, &g_sim.bad[i])) return 1;
    return 0;
}

static int g_srv_trusted;                    /* P5 passed: reuse one child */
static int g_srv_alive;                      /* server child is running    */
/* A reused child keeps engine globals mutated by its earlier runs; P5 proved
 * that harmless at boot, but a 65-unit run-to-run deviation was measured once
 * after a long session.  Bound the drift by recycling the child. */
#define SRV_MAX_RUNS 64
static int g_srv_runs;

static void sim_release(void)
{
    /* The persistent server's page and child must survive between sims;
     * only an explicit server restart (stall/disable) releases them. */
    if (g_srv_alive) return;
    if (g_hdr[0] || g_hdr[1]) step_loop_release(g_hdr);
    g_shm = 0;
}

/* Drop the server child.  step_loop_release asks it to stop at its next tick
 * and abandons it when it does not come back; it never SIGKILLs a child that
 * may be inside step().  The next start forks a fresh one. */
static void sim_server_stop(void)
{
    if (!g_srv_alive) return;
    g_srv_alive = 0;
    if (g_hdr[0] || g_hdr[1]) {
        if (step_loop_release(g_hdr) == 1)
            hud_log("sim: server child parked (wedged, left alive)");
    }
    g_shm = 0;
}

void hud_sim_cancel(void)
{
    if (g_sim.state == S_RUNNING) {
        if (g_srv_alive && g_shm) {
            /* The server child owns this run, and killing it would cost a fork.
             * Ask it to stop at its next tick instead: the shot is abandoned,
             * the page stays valid, the server keeps serving.  Without this a
             * superseded sim held the lane for its full wall time, which is
             * exactly the wait you feel when the aim moves during a verdict. */
            int tries = 0;
            step_loop_abort(g_hdr[0]);
            while (*(volatile int *)g_shm < 0 && tries++ < 250) {
                struct timespec ts = { 0, 1000000 };
                nanosleep(&ts, 0);
            }
            if (*(volatile int *)g_shm < 0) {
                /* The child never reached its abort check (a wedged tick, not
                 * a slow one).  Park it: the next start forks a fresh server,
                 * and the wedged one is left alone rather than killed inside
                 * step().  See stop_child() in step_loop_payload.c. */
                sim_server_stop();
                hud_log("sim: cancel had to park the server child");
            } else {
                *(volatile int *)(g_shm + 12) = 0;  /* re-arm for the next run */
            }
        } else {
            sim_release();
        }
        g_sim.state = S_IDLE;
        hud_log("sim: cancelled");
    }
}

static int table_at_rest(const HudSnap *s)
{
    for (int i = 0; i < 16; i++) {
        if (s->b[i].state != 1) continue;
        if (s->b[i].vx > 0.5 || s->b[i].vx < -0.5) return 0;
        if (s->b[i].vy > 0.5 || s->b[i].vy < -0.5) return 0;
    }
    return 1;
}

/* Copy the live structs and turn them into a shot: park everything off the
 * table, force state 1, zero every velocity, then arm the cue.  Mirrors
 * engine_verifier._build_clones and cue_writes exactly. */
static int build(const HudSnap *s, double ux, double uy, double raw,
                 const unsigned char *src, const uint64_t *src_ids)
{
    uint64_t ids[16];
    int cue_slot = -1, nparked = 0;
    int donor = -1, next_id = 0;
    int used[16];
    uint32_t parked_mask = 0;
    double v, vx, vy, scalar, sx, sy, sz;

    int rc = 0;
    if (!s->array || !s->table || !g_step) return -1;
    /* A snapshot taken while the table was at rest (the exact path's input)
     * is copied verbatim: by the time motion is detected the live structs
     * have already moved a tick or two, and starting from them would be
     * starting from the middle of the shot. */
    if (src) {
        memcpy(g_block, src, SIM_BLOCK_BYTES);
        memcpy(ids, src_ids, sizeof(ids));
    } else {
        rc = hud_live_structs(g_block, ids, 0);
        if (rc != 0) return rc;   /* real code: -2/-4 dead array, -5 bad halfwidth, ... */
    }

    /* The game NULLs the array slot of every potted ball, so a match in
     * progress has fewer than 16 live structs.  The child still wants a full
     * sixteen: a slot it does not get a copy for keeps whatever the last build
     * left there, and a stale struct's scene pointers are exactly the kind of
     * thing that faults the child.  Clone a live struct into each dead slot, so
     * every pointer in the block is valid, give it an id no ball is using, and
     * mark it off -- the loop below then parks it outside the rails. */
    memset(used, 0, sizeof(used));
    for (int i = 0; i < 16; i++) {
        int32_t id = (int32_t)(int64_t)ids[i];
        if (id < 0) continue;
        if (donor < 0) donor = i;
        if (id < 16) used[id] = 1;
    }
    if (donor < 0) return -3;
    for (int i = 0; i < 16; i++) {
        unsigned char *b = g_block + (size_t)i * SIM_BALL;
        int32_t id;
        if ((int32_t)(int64_t)ids[i] >= 0) continue;
        memcpy(b, g_block + (size_t)donor * SIM_BALL, SIM_BALL);
        while (next_id < 16 && used[next_id]) next_id++;
        if (next_id >= 16) return -3;          /* 16 slots, one of them dead */
        used[next_id] = 1;
        id = next_id++;
        ids[i] = (uint64_t)id;
        st_i32(b + SIM_ID_OFF, id);
        st_i32(b + SIM_STATE_OFF, 0);
    }

    g_sim.nparked = 0;
    for (int i = 0; i < 16; i++) {
        unsigned char *b = g_block + (size_t)i * SIM_BALL;
        int32_t st = ld_i32(b + SIM_STATE_OFF);
        int32_t one = 1;
        double zero = 0.0, px, py;

        if (st == 1) {
            px = ld_f64(b + SIM_POS_OFF);
            py = ld_f64(b + SIM_POS_OFF + 8);
        } else {
            px = HUD_HL + 12.0;
            py = -60.0 + 10.0 * (double)nparked;
            g_sim.parked[g_sim.nparked++] = (int)ids[i];
            parked_mask |= 1u << i;
            nparked++;
        }
        st_f64(b + SIM_POS_OFF, px);
        st_f64(b + SIM_POS_OFF + 8, py);
        st_f64(b + SIM_VEL_OFF, zero);
        st_f64(b + SIM_VEL_OFF + 8, zero);
        st_i32(b + SIM_STATE_OFF, one);
        if (ids[i] == 0) cue_slot = i;
    }
    if (cue_slot < 0) return -3;

    /* takeShot: v = K * (1 - sqrt(1 - raw)), spin = K_spin * v / r scaled by the
     * english dot.  The direction is carried as a unit vector, so no atan2. */
    raw = raw_snap(raw);
    v = s->k_base * (1.0 - __builtin_sqrt(1.0 - raw));
    vx = v * ux;
    vy = v * uy;
    scalar = (s->k_spin * v) / HUD_R_BALL;
    sx = uy * s->ey * scalar;
    sy = -ux * s->ey * scalar;
    sz = s->ex * scalar;

    {
        unsigned char *b = g_block + (size_t)cue_slot * SIM_BALL;
        st_f64(b + SIM_VEL_OFF, vx);
        st_f64(b + SIM_VEL_OFF + 8, vy);
        st_f64(b + SIM_SPIN_OFF, sx);
        st_f64(b + SIM_SPIN_OFF + 8, sy);
        st_f64(b + SIM_SPIN_OFF + 16, sz);
    }

    SIM_CTX[0] = 1;                    /* the gate byte */
    st_f64(SIM_CTX + 8, g_run_dt ? g_run_dt : g_dt);
    /* Slots parked off the table (potted balls, and the stand-ins cloned into
     * their NULL slots).  The child must not count these as "still moving":
     * outside the rails the engine's own physics keeps nudging them, so the
     * rest test never fired and every sim ran to its cap -- which truncated
     * long shots and left the cue rest marker at the cap instead of at rest. */
    st_i32(SIM_CTX + 0x20, (int32_t)parked_mask);
    st_f64(SIM_CTX + 16, 0.0);

    /* The digest of what the child is actually about to run, so a trace can be
     * judged fresh against a live snapshot's digest. */
    {
        int32_t id[16], st[16];
        double bx[16], by[16];
        for (int i = 0; i < 16; i++) {
            const unsigned char *b = g_block + (size_t)i * SIM_BALL;
            id[i] = ld_i32(b + SIM_ID_OFF);
            st[i] = ld_i32(b + SIM_STATE_OFF);
            bx[i] = ld_f64(b + SIM_POS_OFF);
            by[i] = ld_f64(b + SIM_POS_OFF + 8);
        }
        g_sim.rack = hud_digest_balls(id, st, bx, by, 16);
    }
    return cue_slot;
}

static int start(const HudSnap *s, const HSimKey *k, double ux, double uy, double raw,
                 const unsigned char *src, const uint64_t *src_ids)
{
    unsigned long dt_bits = 0;
    int ticks, rc, cue_slot;
    double t0;

    /* dt=1/30 is byte-identical to 1/60 (the engine sub-steps internally) and
     * halves the wall time; only the verdict servo keeps the user-facing 1/60.
     * P6 measured the residual divergence at 0.008 units even at raw=1.00, so
     * the tick rate is NOT the source of a large path error -- do not "fix" a
     * power-dependent miss by halving the step, it only costs wall time. */
    g_run_dt = (k->kind == 1) ? g_dt : (1.0 / 30.0);
    cue_slot = build(s, ux, uy, raw, src, src_ids);
    g_last_build_rc = cue_slot < 0 ? cue_slot : 0;
    if (cue_slot < 0) {
        hud_log("sim: cannot build the clones (%d)", cue_slot);
        return -1;
    }
    memcpy(&dt_bits, &g_run_dt, sizeof(dt_bits));
    /* 10 s for both: a medium-power shot takes 4-7 s to settle (the verdict
     * traces measure 242-397 ticks at 1/60), so a 6 s preview cap cut the line
     * off exactly when the player hit harder.  The child's rest test ends the
     * run as soon as the table is quiet, so this cap only costs on shots that
     * genuinely last that long. */
    ticks = (int)(10.0 / g_run_dt);
    if (ticks > SIM_TRACE_TICKS - 1) ticks = SIM_TRACE_TICKS - 1;

    g_sim.key = *k;
    g_sim.kind = k->kind;
    g_sim.cand = k->cand;
    g_sim.target = k->target;
    g_sim.pocket = k->pocket;
    g_sim.hb_last = -1;
    g_sim.hb_same = 0;
    /* Store what the child was actually armed with, not the sampled value:
     * build() snaps the top of the gauge, and the audit's vpred / the power
     * marker must describe the run, or a full-power shot still reads as 0.99
     * and looks 11% short when it is exact. */
    g_sim.cur_raw = raw_snap(raw);
    g_sim.pv_cue_slot = cue_slot;
    g_sim.pv_nparked = g_sim.nparked;
    for (int i = 0; i < 16; i++) {
        g_sim.pv_ids[i] = ld_i32(g_block + (size_t)i * SIM_BALL + SIM_ID_OFF);
        g_sim.pv_parked[i] = i < g_sim.nparked ? g_sim.parked[i] : -1;
    }

    t0 = now_s();
    if (g_srv_trusted) {
        /* Persistent server: no fork.  First call (or after a stall) forks
         * the one long-lived child; every sim is just a request. */
        if (!g_srv_alive) {
            rc = step_loop_server_start((unsigned long)s->table,
                                        (void (*)(unsigned long, void *, int))g_step,
                                        g_hdr);
            if (rc == 0) {
                g_srv_alive = 1;
                pin_pid(g_hdr[1]);
                hud_log("sim: server child forked pid=%lu", g_hdr[1]);
            }
        } else {
            rc = 0;
        }
        if (rc == 0)
            rc = step_loop_server_submit(g_hdr[0], g_block,
                                         (unsigned long)s->array,
                                         g_run_dt ? g_run_dt : g_dt, ticks);
        if (rc == 0) g_srv_runs++;
        if (rc != 0) {
            hud_log("sim: server submit refused (%d)", rc);
            sim_release();
            return -1;
        }
    } else {
        rc = sim_fork_detached((unsigned long)s->table,
                               (void (*)(unsigned long, void *, int))g_step,
                               SIM_CTX, (unsigned long)g_block,
                               (unsigned long *)s->array, ticks, dt_bits, g_hdr);
        if (rc != 0) {
            hud_log("sim: detached fork refused (%d)", rc);
            sim_release();
            return -1;
        }
    }
    g_shm = (volatile unsigned char *)g_hdr[0];
    g_sim.state = S_RUNNING;
    g_sim.t_start = t0;
    g_sim.t_hb = t0;
    return 0;
}

/* ---- harvest ---------------------------------------------------------------- */

static void publish_verdict(HTrace *t, int ticks, int cue_slot,
                            const unsigned char *shm, int cand, double cur_raw)
{
    const unsigned char *fin = shm + 16;
    int potted_mask = 0, scratch = 0, verdict = 0;

    for (int i = 0; i < 16; i++) {
        const unsigned char *b = fin + (size_t)i * SIM_BALL;
        int32_t id = ld_i32(b + SIM_ID_OFF);
        int32_t st = ld_i32(b + SIM_STATE_OFF);
        if (st == 4 && id >= 0 && id < 16) potted_mask |= 1 << id;
    }
    scratch = (potted_mask & 1) ? 1 : 0;
    if (scratch) verdict = 3;
    else if (t->target >= 0 && t->target < 16 && (potted_mask & (1 << t->target)))
        verdict = 1;
    else if (potted_mask & ~1) verdict = 2;
    else verdict = 0;

    t->verdict = verdict;
    t->scratch = scratch;
    t->potted_mask = potted_mask;
    t->ticks = ticks;
    /* cue-ball rest position: the marker the player reads for next-shot
     * position and scratch risk */
    if (cue_slot >= 0) {
        const unsigned char *cb = fin + (size_t)cue_slot * SIM_BALL;
        t->cue_x = (float)ld_f64(cb + SIM_POS_OFF);
        t->cue_y = (float)ld_f64(cb + SIM_POS_OFF + 8);
        t->cue_potted = (ld_i32(cb + SIM_STATE_OFF) == 4);
    } else {
        t->cue_potted = 1;
    }
    /* the power that actually potted, for the slider gauge */
    t->pot_raw = (t->kind == 1 && verdict == 1) ? (float)cur_raw : -1.0f;
    t->cand = cand;
}

static void build_paths(HTrace *t, int ticks, int cue_slot,
                        const unsigned char *shm, const int *ids,
                        const int *parked, int nparked)
{
    const unsigned char *ring = shm + SIM_TRACE_OFF;
    int target_slot = -1;
    int keep[HUD_TRACE_MAXB];
    double dist[16];
    int nkeep = 0;

    if (ticks < 1) return;
    if (ticks > SIM_TRACE_TICKS - 1) ticks = SIM_TRACE_TICKS - 1;

    for (int i = 0; i < 16; i++) {
        const unsigned char *p0 = ring + (size_t)i * SIM_TRACE_REC;
        const unsigned char *p1 = ring + (size_t)ticks * SIM_NBALLS * SIM_TRACE_REC
                                       + (size_t)i * SIM_TRACE_REC;
        double dx = ld_f64(p1) - ld_f64(p0);
        double dy = ld_f64(p1 + 8) - ld_f64(p0 + 8);
        dist[i] = __builtin_sqrt(dx * dx + dy * dy);
        if (ids[i] == t->target) target_slot = i;
    }

    /* Every ball the shot moves gets a line.  The ring already holds all 16 per
     * tick; the old code pruned to the six most-moved, which is why only the
     * cue, the target and a few neighbours ever had a path.  Order stays cue,
     * solver target, then the rest: the renderer pairs morphs by id, so this
     * only fixes draw order and keeps the log readable. */
    if (cue_slot >= 0) keep[nkeep++] = cue_slot;
    if (target_slot >= 0 && target_slot != cue_slot) keep[nkeep++] = target_slot;
    for (int i = 0; i < 16 && nkeep < HUD_TRACE_MAXB; i++) {
        int seen = 0, is_parked = 0, id;
        if (i == cue_slot || i == target_slot) continue;
        for (int j = 0; j < nkeep; j++) if (keep[j] == i) seen = 1;
        id = ids[i];
        for (int j = 0; j < nparked; j++)
            if (id == parked[j]) is_parked = 1;
        if (seen || is_parked) continue;
        if (dist[i] < 0.05) continue;   /* stationary: a zero-length line is noise */
        keep[nkeep++] = i;
    }

    for (int j = 0; j < nkeep; j++) {
        int slot = keep[j];
        HPath *hp = &t->p[j];
        /* Ceiling division, so the samples always span the whole shot.  Floor
         * (600/255 = 2) fitted 301 samples into a 256-point path by dropping
         * the tail -- the line stopped short and then jumped to the end. */
        int stride = (ticks + HUD_TRACE_MAXP - 2) / (HUD_TRACE_MAXP - 1);
        int n = 0;
        if (stride < 1) stride = 1;
        hp->id = ids[slot];
        for (int k = 0; k <= ticks && n < HUD_TRACE_MAXP; k += stride) {
            const unsigned char *rec = ring + ((size_t)k * SIM_NBALLS + (size_t)slot) * SIM_TRACE_REC;
            double x = ld_f64(rec), y = ld_f64(rec + 8);
            /* A potted clone travels down the chute forever; a parked one starts
             * outside the rail. Stop the path at the table edge. */
            if (x > HUD_HL + 8.0 || x < -HUD_HL - 8.0 ||
                y > HUD_HW + 8.0 || y < -HUD_HW - 8.0) break;
            hp->xy[n * 2] = (float)x;
            hp->xy[n * 2 + 1] = (float)y;
            n++;
        }
        /* The stride stops short of the last tick whenever the shot is longer
         * than HUD_TRACE_MAXP samples (600 ticks / stride 2 = 300 > 256), so
         * the drawn path ended ~15% before the ball actually stopped.  Always
         * keep the final sample; the table-edge test above still applies. */
        if (n > 0 && n < HUD_TRACE_MAXP) {
            const unsigned char *rec = ring +
                ((size_t)ticks * SIM_NBALLS + (size_t)slot) * SIM_TRACE_REC;
            double x = ld_f64(rec), y = ld_f64(rec + 8);
            if (x <= HUD_HL + 8.0 && x >= -HUD_HL - 8.0 &&
                y <= HUD_HW + 8.0 && y >= -HUD_HW - 8.0) {
                hp->xy[n * 2] = (float)x;
                hp->xy[n * 2 + 1] = (float)y;
                n++;
            }
        }
        if (n < 2) { hp->n = 0; hp->id = -1; continue; }
        hp->n = n;
    }
    t->npaths = nkeep;
}

/* The trace identity must include THE SHOT ITSELF.  rack^kind^cand is not
 * enough: every preview in the same rack shares cand=0, so the display would
 * treat each new direction/power as the same trace and freeze on the first. */
static void trace_fill(HTrace *t, const HSimKey *k, uint64_t rack, int kind,
                       int predictive, int target, int pocket)
{
    uint64_t h = k->rack;
    h ^= (uint64_t)kind << 56;
    h ^= (uint64_t)k->cand << 48;
    h ^= (uint64_t)(uint32_t)k->qux * 0x9e3779b97f4a7c15ull;
    h ^= (uint64_t)(uint32_t)k->quy * 0xc2b2ae3d27d4eb4full;
    h ^= (uint64_t)(uint32_t)k->qraw * 0x165667b19e3779f9ull;
    h ^= (uint64_t)(uint32_t)k->qex << 32;
    h ^= (uint64_t)(uint32_t)k->qey << 24;
    t->key = h;
    t->rack = rack;
    t->kind = kind;
    t->predictive = predictive;
    t->target = target;
    t->pocket = pocket;
}

static void audit_capture(const HTrace *t);   /* defined with the lanes below */

/* The exact path (kind 2) is the line the player actually sees after firing,
 * so it -- not the preview -- is what has to match the game.  Kept separately
 * because the preview's finals are captured from a different trace. */
static struct {
    float    x[16], y[16];
    int      have[16];
    uint32_t potted;
    double   raw;
    int      valid;
} g_exact;

static void harvest(int ticks)
{
    /* 33 KB now that every ball gets a path: keep it off the stack.  harvest()
     * only ever runs on the discovery thread. */
    static HTrace t;

    memset(&t, 0, sizeof(t));
    trace_fill(&t, &g_sim.key, g_sim.rack, g_sim.kind, g_sim.predictive,
               g_sim.target, g_sim.pocket);

    build_paths(&t, ticks, g_sim.pv_cue_slot, (const unsigned char *)g_shm,
                g_sim.pv_ids, g_sim.pv_parked, g_sim.pv_nparked);
    publish_verdict(&t, ticks, g_sim.pv_cue_slot, (const unsigned char *)g_shm,
                    g_sim.cand, g_sim.cur_raw);
    trace_publish(&t);
    if (g_sim.kind == 0) audit_capture(&t);
    if (g_sim.kind == 2) {
        /* The exact path IS the drawn line after a shot.  Record its finals so
         * the audit compares the game against what the player actually saw,
         * not against a preview built from an older power sample. */
        const unsigned char *fin = (const unsigned char *)g_shm + 16;
        memset(g_exact.have, 0, sizeof(g_exact.have));
        for (int i = 0; i < 16; i++) {
            const unsigned char *b = fin + (size_t)i * SIM_BALL;
            int32_t id = ld_i32(b + SIM_ID_OFF);
            if (id < 0 || id > 15) continue;
            g_exact.have[id] = 1;
            g_exact.x[id] = (float)ld_f64(b + SIM_POS_OFF);
            g_exact.y[id] = (float)ld_f64(b + SIM_POS_OFF + 8);
        }
        g_exact.potted = (uint32_t)t.potted_mask;
        g_exact.raw = g_sim.cur_raw;
        g_exact.valid = 1;
    }

    {
        static int nlog;
        if (++nlog <= 3 || (nlog % 64) == 0)
            hud_log("trace: paths=%d kind=%d ticks=%d ms=%.1f", t.npaths, t.kind,
                    ticks, (now_s() - g_sim.t_start) * 1000.0);
    }

    if (g_sim.kind == 1) {
        hud_log("verdict: cand=%d target=%d pocket=%d engine=%s potted=%x ticks=%d",
                g_sim.cand, t.target, t.pocket,
                t.verdict == 1 ? "pot" : t.verdict == 2 ? "other-pot" :
                t.verdict == 3 ? "scratch" : "miss",
                (unsigned)t.potted_mask, ticks);
    }
}

/* ---- shot audit -------------------------------------------------------------
 * The preview is only worth drawing if it matches what the game then does.
 * Record the predicted finals of every preview, and when the game's own shot
 * comes back to rest, compare ball by ball.  Decomposing the cue error into
 * along-track and cross-track separates the two ways a prediction can be
 * wrong: along-track = the speed (power mapping / friction) is off,
 * cross-track = the direction (collision resolution) is off.  Both are logged
 * with the power that produced them, which is the only way to answer "is it
 * the power?" without guessing.
 */
static struct {
    float    x[16], y[16];
    int      have[16];
    uint32_t potted;
    double   raw, raw_fire, ux, uy, kbase;
    int      predictive;
    int      armed, was_rest;
    /* The game's own shot, sampled on the first tick the table moves: its
     * direction and speed are the ground truth the preview is judged against. */
    double   svx, svy, sv, aimdot;
    int      have_shot;
} g_audit;

static void audit_capture(const HTrace *t)
{
    const unsigned char *fin = (const unsigned char *)g_shm + 16;

    memset(g_audit.have, 0, sizeof(g_audit.have));
    for (int i = 0; i < 16; i++) {
        const unsigned char *b = fin + (size_t)i * SIM_BALL;
        int32_t id = ld_i32(b + SIM_ID_OFF);
        if (id < 0 || id > 15) continue;
        g_audit.have[id] = 1;
        g_audit.x[id] = (float)ld_f64(b + SIM_POS_OFF);
        g_audit.y[id] = (float)ld_f64(b + SIM_POS_OFF + 8);
    }
    g_audit.potted = (uint32_t)t->potted_mask;
    g_audit.raw = g_sim.cur_raw;
    g_audit.ux = (double)(int32_t)g_sim.key.qux / 700.0;
    g_audit.uy = (double)(int32_t)g_sim.key.quy / 700.0;
    g_audit.predictive = g_sim.predictive;
}

static void audit_report(const HudSnap *s)
{
    double maxerr = 0.0, along = 0.0, cross = 0.0;
    double emaxerr = 0.0, ealong = 0.0, ecross = 0.0;
    int n = 0, gone = 0, cue = 0;
    int en = 0, egone = 0, ecue = 0;

    for (int id = 0; id < 16; id++) {
        int j;
        if (!g_audit.have[id]) continue;
        if (g_audit.potted & (1u << id)) { gone++; continue; }
        for (j = 0; j < 16; j++)
            if (s->b[j].id == id && s->b[j].state == 1) break;
        if (j == 16) { gone++; continue; }
        {
            double dx = s->b[j].x - g_audit.x[id];
            double dy = s->b[j].y - g_audit.y[id];
            double d = __builtin_sqrt(dx * dx + dy * dy);
            if (d > maxerr) maxerr = d;
            if (id == 0) {
                along = dx * g_audit.ux + dy * g_audit.uy;
                cross = -dx * g_audit.uy + dy * g_audit.ux;
                cue = 1;
            }
        }
        n++;
    }
    /* The same comparison against the exact path: this is the line that was on
     * screen when the balls started moving, so this is the error the player
     * actually saw.  Reported separately so a stale preview can no longer
     * masquerade as an inaccurate drawn path. */
    if (g_exact.valid) {
        for (int id = 0; id < 16; id++) {
            int j;
            if (!g_exact.have[id]) continue;
            if (g_exact.potted & (1u << id)) { egone++; continue; }
            for (j = 0; j < 16; j++)
                if (s->b[j].id == id && s->b[j].state == 1) break;
            if (j == 16) { egone++; continue; }
            {
                double dx = s->b[j].x - g_exact.x[id];
                double dy = s->b[j].y - g_exact.y[id];
                double d = __builtin_sqrt(dx * dx + dy * dy);
                if (d > emaxerr) emaxerr = d;
                if (id == 0) {
                    ealong = dx * g_audit.ux + dy * g_audit.uy;
                    ecross = -dx * g_audit.uy + dy * g_audit.ux;
                    ecue = 1;
                }
            }
            en++;
        }
        g_exact.valid = 0;
    }
    {
        /* aimdot = cos(angle) between the direction the preview simulated and
         * the direction the game actually fired.  1.000 means the shot we
         * predicted IS the shot that was taken, so the position error below is
         * the engine's; anything less and the preview was simply stale. */
        double vpred = g_audit.kbase * (1.0 - __builtin_sqrt(1.0 - g_audit.raw));
        hud_log("audit: raw=%.3f fire=%.3f pred=%d balls=%d gone=%d maxerr=%.2f "
                "cue_along=%.2f cue_cross=%.2f aimdot=%.3f vpred=%.1f vact=%.1f",
                g_audit.raw, g_audit.raw_fire, g_audit.predictive ? 0 : 1, n, gone, maxerr,
                cue ? along : 0.0, cue ? cross : 0.0,
                g_audit.have_shot ? g_audit.aimdot : 0.0, vpred, g_audit.sv);
        if (en) {
            hud_log("exact: raw=%.3f balls=%d gone=%d maxerr=%.2f "
                    "cue_along=%.2f cue_cross=%.2f",
                    g_exact.raw, en, egone, emaxerr,
                    ecue ? ealong : 0.0, ecue ? ecross : 0.0);
        }
    }
}

/* ---- parallel verdict lanes -------------------------------------------------
 * The ranked candidates are independent: same rack, same clones, only the cue
 * velocity differs.  Run one per server child and they finish together instead
 * of one after another.  Each lane publishes its own trace (kind 1, its own
 * cand) into the same stream, so the renderer's per-candidate cache picks them
 * up with no change at all.
 */
#define VB_N 3

typedef struct {
    int      state;            /* 1 = a sim is in flight on this lane */
    int      done;             /* candidate answered, or power exhausted */
    int      cand, fails;
    double   raw, boost;
    double   t_start, t_hb, t_next;
    int      hb_last;
    unsigned long hdr[2];
    volatile unsigned char *shm;
    HSimKey  k;
    uint64_t rack;
    int      target, pocket, cue_slot;
    int      ids[16], parked[16], nparked;
} VbLane;

static VbLane   g_vb[VB_N];
static HSol     g_vb_sol[VB_N];
static int      g_vb_n;      /* ranked candidates for g_vb_rack */
static uint64_t g_vb_rack;

/* Abandon a lane's run without losing its server: same abort word the preview
 * lane uses.  A wedged child is killed; the next start refolks it. */
static void vb_abort(VbLane *L)
{
    if (L->state != 1) return;
    if (L->shm) {
        int tries = 0;
        step_loop_abort(L->hdr[0]);
        while (*(volatile int *)L->shm < 0 && tries++ < 250) {
            struct timespec ts = { 0, 1000000 };
            nanosleep(&ts, 0);
        }
        if (*(volatile int *)L->shm < 0) {
            step_loop_release(L->hdr);
            L->shm = 0;
        } else {
            *(volatile int *)(L->shm + 12) = 0;
        }
    }
    L->state = 0;
}

static void vb_reset(double now)
{
    for (int i = 0; i < VB_N; i++) {
        vb_abort(&g_vb[i]);
        g_vb[i].done = 0;
        g_vb[i].boost = 0.0;
        g_vb[i].t_next = now;
        g_vb[i].fails = 0;
    }
}

static int vb_start(VbLane *L, const HudSnap *s, int cand)
{
    const HSol *c = &g_vb_sol[cand];
    double ux = c->dx, uy = c->dy;
    /* Same snap the sim itself applies (see raw_snap): keep L->raw equal to
     * the value the child is actually armed with, or the gauge marker and the
     * "power maxed" test disagree with the run. */
    double raw = raw_snap(c->raw + L->boost);
    int cue_slot, ticks, rc;

    g_run_dt = g_dt;
    cue_slot = build(s, ux, uy, raw, 0, 0);
    if (cue_slot < 0) return -1;

    L->cue_slot = cue_slot;
    L->nparked = g_sim.nparked;
    for (int i = 0; i < 16; i++) {
        L->ids[i] = ld_i32(g_block + (size_t)i * SIM_BALL + SIM_ID_OFF);
        L->parked[i] = i < g_sim.nparked ? g_sim.parked[i] : -1;
    }
    L->rack = g_sim.rack;
    L->cand = cand;
    L->raw = raw;
    L->target = c->target;
    L->pocket = c->pocket;
    key_from(s, 1, cand, c, ux, uy, raw, &L->k);

    ticks = (int)(10.0 / g_dt);
    if (ticks > SIM_TRACE_TICKS - 1) ticks = SIM_TRACE_TICKS - 1;

    if (!L->hdr[0]) {
        rc = step_loop_server_start((unsigned long)s->table,
                                    (void (*)(unsigned long, void *, int))g_step,
                                    L->hdr);
        if (rc != 0) return -2;
        pin_pid(L->hdr[1]);
        hud_log("verdict: lane %d server pid=%lu", cand, L->hdr[1]);
    }
    rc = step_loop_server_submit(L->hdr[0], g_block, (unsigned long)s->array,
                                 g_dt, ticks);
    if (rc != 0) {
        step_loop_release(L->hdr);
        L->shm = 0;
        return -3;
    }
    L->shm = (volatile unsigned char *)L->hdr[0];
    L->state = 1;
    L->t_start = now_s();
    L->t_hb = L->t_start;
    L->hb_last = -1;
    return 0;
}

static int harvest_lane(VbLane *L, int ticks)
{
    static HTrace t;

    memset(&t, 0, sizeof(t));
    trace_fill(&t, &L->k, L->rack, 1, 0, L->target, L->pocket);
    build_paths(&t, ticks, L->cue_slot, (const unsigned char *)L->shm,
                L->ids, L->parked, L->nparked);
    publish_verdict(&t, ticks, L->cue_slot, (const unsigned char *)L->shm,
                    L->cand, L->raw);
    trace_publish(&t);
    hud_log("verdict: lane=%d target=%d pocket=%d engine=%s potted=%x ticks=%d ms=%.1f",
            L->cand, t.target, t.pocket,
            t.verdict == 1 ? "pot" : t.verdict == 2 ? "other-pot" :
            t.verdict == 3 ? "scratch" : "miss",
            (unsigned)t.potted_mask, ticks, (now_s() - L->t_start) * 1000.0);
    return t.verdict;
}

static void vb_poll(const HudSnap *s, double now)
{
    /* Rank once per rack, not once per poll.  Re-ranking every 8 ms was pure
     * waste, and worse: when the order changed under a lane in flight, the
     * lane kept its old done/boost state for a different candidate, so a
     * freshly ranked shot could be skipped as "already answered".  A new
     * ranking now resets the lanes with it. */
    if (s->rack != g_vb_rack) {
        vb_reset(now);
        g_vb_rack = s->rack;
        g_vb_n = hud_solve_rank(s, -1, VB_N, g_vb_sol);
        if (g_vb_n < 0) g_vb_n = 0;
    }
    if (g_vb_n <= 0) return;

    for (int i = 0; i < g_vb_n; i++) {
        VbLane *L = &g_vb[i];

        if (L->state == 1) {
            int st = *(volatile int *)L->shm;
            int hb = *(volatile int *)(L->shm + 4);
            if (hb != L->hb_last) { L->hb_last = hb; L->t_hb = now; }
            if (st >= 0) {
                int v = harvest_lane(L, st);
                L->state = 0;
                L->fails = 0;
                if (v == 1 || v == 3 || L->raw >= 0.95) {
                    L->done = 1;
                    L->t_next = now + 0.2;
                } else {
                    /* Same aim, more power: the solver's raw regularly dies
                     * short of the pocket, so let the engine raise it. */
                    L->boost += 0.3;
                    L->t_next = now + 0.05;
                }
            } else if ((now - L->t_hb > 0.25 && now - L->t_start > 0.4) ||
                       now - L->t_start > 4.0) {
                hud_log("verdict: lane %d stalled (hb=%d)", L->cand, hb);
                vb_abort(L);
                L->fails++;
                L->t_next = now + (L->fails >= 5 ? 4.0 : 0.5);
                if (L->fails >= 5) L->done = 1;
            }
            continue;
        }
        if (L->done || now < L->t_next) continue;
        if (vb_start(L, s, i) != 0) {
            L->fails++;
            L->t_next = now + 0.5;
            if (L->fails >= 5) {
                L->done = 1;
                hud_log("verdict: lane %d disabled", L->cand);
            }
        }
    }
}

/* ---- server bring-up --------------------------------------------------------
 * The persistent server is the difference between ~35 ms and ~115 ms per sim:
 * a fresh fork copies the game's page tables (~80 ms), a submit does not.  The
 * probe's P5 is what proves a reused child byte-identical to a fresh fork, but
 * waiting for someone to type "probe" meant the fast path was off by default --
 * every normal launch ran fork-per-sim.  So run P5 once, by itself, the first
 * time a rack is available.  It costs ~150 ms, once, and falls back to forks
 * unchanged if the child disagrees. */
static int g_srv_checked;

static void srv_validate(const HudSnap *s)
{
    unsigned long hdr[2] = { 0, 0 };
    volatile unsigned char *shm;
    double fx[16] = { 0 }, fy[16] = { 0 };
    double dev1 = 1.0, dev2 = 1.0;
    int tk_f = 0, rc;

    g_run_dt = 0;
    rc = step_loop_server_start((unsigned long)s->table,
                                (void (*)(unsigned long, void *, int))g_step, hdr);
    if (rc != 0) {
        hud_log("srv: start refused (%d)", rc);
        return;
    }
    /* ONE build, three runs.  Rebuilding between them re-reads live ball
     * positions: if the table is still settling the reference and the server
     * are fed different racks and the deviation measures the input, not the
     * child -- which is how a perfectly good server got rejected at boot
     * (dev=0.008 on a byte-identical engine). */
    if (build(s, 1.0, 0.0, 0.5, 0, 0) < 0) {
        hud_log("srv: no clones, staying with fork-per-sim");
        step_loop_release(hdr);
        return;
    }
    {
        unsigned long dtb = 0;
        unsigned long ref[2] = { 0, 0 };
        memcpy(&dtb, &g_dt, sizeof(dtb));
        if (sim_fork_detached((unsigned long)s->table,
                              (void (*)(unsigned long, void *, int))g_step,
                              SIM_CTX, (unsigned long)g_block,
                              (unsigned long *)s->array, 600, dtb, ref) == 0) {
            volatile unsigned char *shmr = (volatile unsigned char *)ref[0];
            int tries = 0, st = -1;
            while (tries++ < 400) {
                st = *(volatile int *)shmr;
                if (st >= 0) break;
                { struct timespec ts = { 0, 5000000 }; nanosleep(&ts, 0); }
            }
            tk_f = st;
            for (int i = 0; i < 16; i++) {
                const unsigned char *b = (const unsigned char *)shmr + 16
                                         + (size_t)i * SIM_BALL;
                fx[i] = ld_f64(b + SIM_POS_OFF);
                fy[i] = ld_f64(b + SIM_POS_OFF + 8);
            }
            step_loop_release(ref);
        }
    }
    shm = (volatile unsigned char *)hdr[0];
    for (int run = 0; run < 2 && tk_f > 0; run++) {
        double dev = 0.0;
        int tries = 0, st = -1;
        step_loop_server_submit(hdr[0], g_block, (unsigned long)s->array, g_dt, 600);
        while (tries++ < 400) {
            st = *(volatile int *)shm;
            if (st >= 0) break;
            { struct timespec ts = { 0, 5000000 }; nanosleep(&ts, 0); }
        }
        for (int i = 0; i < 16 && st >= 0; i++) {
            const unsigned char *b = (const unsigned char *)shm + 16
                                     + (size_t)i * SIM_BALL;
            double dx = ld_f64(b + SIM_POS_OFF) - fx[i];
            double dy = ld_f64(b + SIM_POS_OFF + 8) - fy[i];
            double d = __builtin_sqrt(dx * dx + dy * dy);
            if (d > dev) dev = d;
        }
        if (run == 0) dev1 = dev; else dev2 = dev;
    }
    if (tk_f > 0 && dev1 < 0.001 && dev2 < 0.001) {
        g_srv_trusted = 1;
        g_srv_alive = 1;
        g_hdr[0] = hdr[0];
        g_hdr[1] = hdr[1];
        g_shm = shm;
        pin_pid(hdr[1]);
        hud_log("srv: validated (dev=%.3f/%.3f) server pid=%lu", dev1, dev2, hdr[1]);
        /* Pre-fork the verdict lanes now, while nothing is being aimed at:
         * three forks cost a few hundred ms of page-table copy each, and doing
         * that lazily would freeze the discovery thread mid-rack. */
        for (int i = 0; i < VB_N; i++) {
            if (g_vb[i].hdr[0]) continue;
            if (step_loop_server_start((unsigned long)s->table,
                                       (void (*)(unsigned long, void *, int))g_step,
                                       g_vb[i].hdr) == 0) {
                pin_pid(g_vb[i].hdr[1]);
                hud_log("verdict: lane %d pre-forked pid=%lu", i, g_vb[i].hdr[1]);
            }
        }
    } else {
        step_loop_release(hdr);
        hud_log("srv: validation failed (ticks=%d dev=%.3f/%.3f), fork-per-sim",
                tk_f, dev1, dev2);
    }
}

/* ---- polling ---------------------------------------------------------------- */

/* Finish (or abandon) the sim in flight.  Runs before the aim/verdict decision
 * so a preview is harvested even when the aim holder has already gone away --
 * with the verdict lanes rebuilding clones, the preview cannot be left to a
 * later poll. */
static void sim_finish(const HudSnap *s, double now, int want_prev)
{
    int st, hb;

    if (g_sim.state != S_RUNNING) return;

    /* The player's aim outranks a verdict in flight: while the stick is moving
     * a verdict about the previous direction is worthless, and making the
     * preview wait out its whole shot is the lag you feel. */
    if (g_sim.kind == 1 && want_prev) {
        hud_sim_cancel();
        g_sim.t_next = now;
        return;
    }
    st = *(volatile int *)g_shm;
    hb = *(volatile int *)(g_shm + 4);
    if (hb != g_sim.hb_last) {
        g_sim.hb_last = hb;
        g_sim.hb_same = 0;
        g_sim.t_hb = now;
    }
    if (st >= 0) {
        harvest(st);
        sim_done_add(&g_sim.key);  /* answered: do not re-run this key */
        sim_release();
        g_sim.state = S_IDLE;
        g_sim.fails = 0;
        g_sim.t_next = now + (g_sim.kind == 0 ? 0.04 : 0.12);
        if (g_sim.kind == 1) {
            int v = g_trace.verdict;
            if (v == 1 || v == 3 || g_sim.cand >= g_sim.ncand ||
                g_sim.cands[g_sim.cand].raw + g_sim.raw_boost >= 0.95) {
                /* pot / scratch / power maxed: next candidate at base power */
                g_sim.raw_boost = 0.0;
                g_sim.cand = g_sim.cand + 1 < g_sim.ncand ? g_sim.cand + 1 : 0;
                g_sim.key.rack = 0;
            } else {
                /* missed short: same aim, more power */
                g_sim.raw_boost += 0.3;
            }
        }
        return;
    }
    /* A tick costs 2-8 ms, so a quarter second of silence used to mean a
     * wedged child.  On a phone that is swapping it also meant a child that
     * was merely slow, and the old code answered a false stall by SIGKILLing
     * a child that was inside step() -- which is exactly how the game's own
     * render thread ends up waiting on a lock nobody releases.  Wait for a
     * full second of no progress, and give long runs a wall-clock floor. */
    if ((now - g_sim.t_hb > 1.0 && now - g_sim.t_start > 1.0) ||
        now - g_sim.t_start > 8.0) {
        hud_log("sim: child stalled (hb=%d after %.1fs)", hb, now - g_sim.t_start);
        sim_bad_add(&g_sim.key);                /* never retry this shot */
        if (g_srv_alive) sim_server_stop();     /* park + refork next start */
        sim_release();
        g_sim.state = S_IDLE;
        g_sim.fails++;
        g_sim.t_next = now + (g_sim.fails >= 5 ? 4.0 : 0.5);
        if (g_sim.fails >= 5) {
            sim_server_stop();
            g_mode &= ~HUD_MODE_ENGINE;
            hud_log("sim: engine disabled after %d failures", g_sim.fails);
        }
    } else if (s->rack != g_sim.key.rack && now - g_sim.t_start > 0.5) {
        /* Only a new rack invalidates a running sim.  Cancelling on aim drag
         * meant the path NEVER appeared while the player dragged.
         *
         * Compare like with like: key.rack is the digest of the LIVE snapshot
         * this sim was built from.  g_sim.rack is the digest of the CLONES,
         * and those differ the moment a ball is parked off the table (potted
         * balls move to x=H+12 with state forced to 1), so on any table with
         * a pot the old comparison was true from the first tick and every
         * verdict died at 0.5 s. */
        hud_sim_cancel();
        g_sim.t_next = now + 0.2;
    }
}

/* ---- exact path at the moment of the shot --------------------------------
 * The preview can only be as fresh as the last power sample, and the engine
 * needs ~250 ms to run a shot, so the line on screen when the player lets go
 * is always for an earlier power -- measured: preview 0.404/0.810, fired 1.000,
 * cue 44-77% short of the drawn line.  This runs the shot that was ACTUALLY
 * fired: the at-rest snapshot, the release power, the release aim.  It is the
 * same engine on the same structs with the same velocity, so it is the true
 * path by construction (0.13 units, docs/POCKET-ORACLE.md).
 *
 * Synchronous on purpose: the discovery thread has nothing better to do while
 * the balls roll, and a line that arrives after the shot is over is worthless.
 * ~250 ms at dt=1/30, published as kind 2. */
static unsigned char g_rest_block[SIM_BLOCK_BYTES] __attribute__((aligned(64)));
static uint64_t      g_rest_ids[16];
static uint64_t      g_rest_rack;
static int           g_rest_valid;
static double        g_rest_t;

/* The inputs the shot was fired with, sampled while the table was still at
 * rest.  Releasing the cue resets the shot holder and the power gauge in the
 * same frame the table starts moving, so the snapshot that first shows motion
 * no longer carries the aim or the power -- reading it there gives a 0-rad /
 * 0-power shot, or nothing at all when have_aim has already dropped.  The last
 * rest sample is the release sample: latch it, and run the exact path from the
 * latch.  g_fire_t bounds how old it may be; anything older belongs to another
 * shot or another rack. */
static double        g_fire_aim, g_fire_raw, g_fire_ex, g_fire_ey;
static double        g_fire_t;
static int           g_fire_valid;

static void exact_path(const HudSnap *s)
{
    HudSnap fs;
    double ux, uy, raw = g_fire_raw, t0;
    HSimKey k;
    int st;

    /* Every early return used to be silent, so a fire that drew no exact
     * path was indistinguishable from one that never got here.  Log the
     * reason once per shot: this is the only place that can say why. */
    if (!g_rest_valid) { hud_log("sim: exact path skipped (no rest snapshot)"); return; }
    if (!g_fire_valid) { hud_log("sim: exact path skipped (no latched aim/power)"); return; }
    if (now_s() - g_fire_t > 3.0) {
        hud_log("sim: exact path skipped (latch %.1fs old)", now_s() - g_fire_t);
        return;
    }
    if (!(raw > 0.02 && raw <= 1.5)) {
        hud_log("sim: exact path skipped (latched raw=%.3f)", raw);
        return;
    }
    if (!(s->k_base > 100.0)) {
        hud_log("sim: exact path skipped (k_base=%.1f)", s->k_base);
        return;
    }
    if (!(g_mode & HUD_MODE_PATH)) {
        hud_log("sim: exact path skipped (mode=%d)", g_mode);
        return;
    }

    /* Whatever preview is in flight is stale the moment the balls move, and
     * start() would otherwise overwrite its page while it runs. */
    hud_sim_cancel();

    /* Run the latched inputs, not this snapshot's.  The rack digest is the
     * at-rest one the sim actually starts from. */
    fs = *s;
    fs.aim_rad = g_fire_aim;
    fs.have_aim = 1;
    fs.power_raw = raw;
    fs.ex = g_fire_ex;
    fs.ey = g_fire_ey;
    fs.rack = g_rest_rack;

    ux = hud_cos(fs.aim_rad);
    uy = hud_sin(fs.aim_rad);
    key_from(&fs, 2, -1, 0, ux, uy, raw, &k);
    if (start(&fs, &k, ux, uy, raw, g_rest_block, g_rest_ids) != 0) return;
    g_sim.predictive = 0;

    t0 = now_s();
    for (;;) {
        st = *(volatile int *)g_shm;
        if (st >= 0) break;
        if (now_s() - t0 > 8.0) {
            hud_log("sim: exact path stalled, cancelling");
            hud_sim_cancel();
            return;
        }
        usleep(4000);
    }
    harvest(st);
    sim_release();
    g_sim.state = S_IDLE;
    g_sim.t_next = now_s() + 0.04;
    hud_log("sim: exact path published (raw=%.3f ticks=%d, %.0f ms after fire)",
            raw, st, (now_s() - t0) * 1000.0);
}

int hud_sim_poll(const HudSnap *s)
{
    double now = now_s();
    HSimKey pending;

    if (g_probe_req) {
        g_probe_req = 0;
        /* Only from idle: the probe builds clones and submits to the live
         * server page, which would corrupt a sim that is already in flight. */
        if (s->array && g_sim.state == S_IDLE) hud_sim_probe_run();
        else g_probe_req = 1;
    }
    int kind, cand = 0, want_prev = 0;
    const HSol *c = 0;
    double ux = 0.0, uy = 0.0, raw = 0.0;

    if (!s->have_gm) {
        /* No gm: the match ended or the game is in a menu.  Nothing to
         * simulate, and leaving the audit armed would judge the next match's
         * first rest against this one's shot.  Returning before the dbg log
         * also keeps that line out of the lobby. */
        g_audit.armed = 0;
        g_audit.was_rest = 0;
        hud_sim_cancel();
        vb_reset(now);
        g_sim.stable = 0;
        return 0;
    }

    {
        static int dbg = 0;
        dbg++;
        if (dbg < 4 || (dbg % 200) == 0) {
            hud_log("sim: dbg have_gm=%d have_arr=%d cue_ok=%d table=%llx "
                    "is_table=%d rest=%d step=%llx mode=%d grp=%d "
                    "aim=%d pw=%.3f",
                    s->have_gm, s->have_array, s->cue_ok,
                    (unsigned long long)s->table,
                    hud_is_table((uintptr_t)s->table), table_at_rest(s),
                    (unsigned long long)g_step, g_mode, s->my_group,
                    s->have_aim, s->power_raw);
        }
    }

    /* A shot was fired when the table starts moving, and it is over when the
     * table comes back to rest: that is the window in which the preview can be
     * judged against what the game actually did. */
    {
        int rest = table_at_rest(s);

        /* The table the exact path will run from.  Positions do not move while
         * the table rests, so this is one 6 KB read per rack, not per poll. */
        if (rest && s->have_array &&
            (!g_rest_valid || g_rest_rack != s->rack) && now - g_rest_t > 0.1) {
            int rc = hud_live_structs(g_rest_block, g_rest_ids, 0);
            if (rc == 0) {
                g_rest_rack = s->rack;
                g_rest_valid = 1;
                /* A new rack: the latched aim belongs to the previous one. */
                g_fire_valid = 0;
            } else if (now - g_rest_t > 2.0) {
                /* Silent before: a rest snapshot that never got taken made
                 * every fire skip the exact path with no trace of why. */
                hud_log("sim: rest snapshot failed rc=%d", rc);
            }
            g_rest_t = now;
        }
        /* Latch the release inputs.  At rest with a live holder this is the
         * aim and pull the player is about to fire; the moment the table moves
         * the game has already reset them, so this is the last honest sample.
         *
         * The latch must also EXPIRE.  A released stick reads power 0 (or a
         * reset pose at aim 0), and keeping the old value would make the next
         * shot run with the previous shot's power -- measured: preview 0.487
         * against a fired 0.855.  So a rest sample with no pull clears it. */
        if (rest) {
            if (s->have_aim && s->power_raw > 0.02 && s->power_raw <= 1.5) {
                g_fire_aim = s->aim_rad;
                g_fire_raw = s->power_raw;
                g_fire_ex = s->ex;
                g_fire_ey = s->ey;
                g_fire_t = now;
                if (!g_fire_valid) {
                    hud_log("sim: latched release aim=%.3f raw=%.3f", g_fire_aim,
                            g_fire_raw);
                    g_fire_valid = 1;
                }
            } else if (g_fire_valid && now - g_fire_t > 0.35) {
                /* Pull released (or the holder went away) and stayed that way:
                 * this latch no longer describes any shot that can be fired. */
                g_fire_valid = 0;
            }
        }

        if (!rest && g_audit.was_rest && g_audit.have[0] && !g_audit.armed) {
            g_audit.armed = 1;
            g_audit.have_shot = 0;
            g_audit.kbase = s->k_base;
            /* The fire frame has already reset the gauge; use the latch. */
            g_audit.raw_fire = g_fire_valid ? g_fire_raw : s->power_raw;
            for (int i = 0; i < 16; i++) {
                if (s->b[i].id != 0 || s->b[i].state != 1) continue;
                g_audit.svx = s->b[i].vx;
                g_audit.svy = s->b[i].vy;
                g_audit.sv = __builtin_sqrt(g_audit.svx * g_audit.svx +
                                            g_audit.svy * g_audit.svy);
                if (g_audit.sv > 1.0)
                    g_audit.aimdot = (g_audit.ux * g_audit.svx +
                                      g_audit.uy * g_audit.svy) / g_audit.sv;
                g_audit.have_shot = 1;
                break;
            }
            /* Ground truth first: the cue's real velocity is in this frame's
             * snapshot, and exact_path() blocks for ~250 ms. */
            exact_path(s);
        } else if (rest && g_audit.armed) {
            audit_report(s);
            g_audit.armed = 0;
        }
        g_audit.was_rest = rest;
    }

    /* The prologue scan reads 1.5 KB of the engine image; when the base is
     * wrong it fails every time, and this runs at the poll rate (125 Hz), so
     * an unthrottled retry filled hud.log with "no step prologue" lines. */
    if (!g_step) {
        static double t_scan;
        if (now - t_scan > 5.0) {
            t_scan = now;
            g_step = scan_step((uintptr_t)hud_engine_base());
        }
    }
    if (!(g_mode & HUD_MODE_ENGINE) || !g_step) {
        hud_sim_cancel();
        vb_reset(now);
        g_sim.stable = 0;
        return 0;
    }
    if (!s->have_gm || !s->have_array || !s->cue_ok || !hud_is_table((uintptr_t)s->table)) {
        hud_sim_cancel();
        vb_reset(now);
        g_sim.stable = 0;
        return 0;
    }
    if (!table_at_rest(s)) {
        hud_sim_cancel();
        vb_reset(now);
        g_sim.stable = 0;
        return 0;
    }

    /* First rack of the session: prove the server once so every sim after this
     * one is a submit instead of a fork.  Idle only -- it builds clones. */
    if (!g_srv_checked && g_sim.state == S_IDLE) {
        g_srv_checked = 1;
        if (!g_srv_trusted && !g_srv_alive) srv_validate(s);
    }
    /* Idle recycle: the next start forks a clean child (one fork, and never
     * in the middle of a preview). */
    if (g_srv_alive && g_sim.state == S_IDLE && g_srv_runs >= SRV_MAX_RUNS) {
        sim_server_stop();
        g_srv_runs = 0;
        hud_log("sim: server recycled after %d runs", SRV_MAX_RUNS);
    }

    want_prev = ((g_mode & HUD_MODE_PATH) && s->have_aim) ? 1 : 0;

    /* A sim in flight is always finished first, whatever the aim is doing now. */
    sim_finish(s, now, want_prev);
    if (g_sim.state == S_RUNNING) return 0;

    /* While the player is aiming, the verdict lanes have nothing to say about
     * the current shot -- and if they kept publishing they would overwrite the
     * preview's trace in the single display slot.  Stop them; the cached
     * candidate lines stay on screen. */
    if (want_prev) vb_reset(now);

    /* The player's own aim wins: while the stick is pulled, the preview is what
     * must be on screen.  The verdict layer answers when the stick is idle.
     * (Verdict priority here is what made "both" show the solver's shot while
     * the player was aiming something else.) */
    if (want_prev) {
        kind = 0;
        ux = hud_cos(s->aim_rad);
        uy = hud_sin(s->aim_rad);
        raw = s->power_raw;
        if (raw <= 0.02) {
            /* Aim-only preview: the stick is not pulled, so there is no real
             * power.  Use the player's last pull (or half) and mark the trace
             * predictive -- hud_gl draws it dimmer so the assumed part is
             * visually distinct.  The moment real power arrives the key
             * changes and this is replaced by the true path. */
            raw = g_sim.last_pull > 0.02 ? g_sim.last_pull : 0.5;
            g_sim.predictive = 1;
        } else {
            g_sim.predictive = 0;
            g_sim.last_pull = raw;
        }
    } else if ((g_mode & HUD_MODE_VERDICT) && g_srv_trusted) {
        /* Three candidates, three children: they finish together instead of
         * one after another, and none of them can block a preview because the
         * preview owns the other server. */
        vb_poll(s, now);
        g_sim.stable = 0;
        return 0;
    } else if (g_mode & HUD_MODE_VERDICT) {
        int n = hud_solve_rank(s, -1, 3, g_sim.cands);
        if (n <= 0) {
            static int lz;
            if (lz++ < 3 || (lz % 600) == 0)
                hud_log("sim: verdict no candidates (grp=%d)", s->my_group);
            g_sim.stable = 0;
            return 0;
        }
        g_sim.ncand = n;
        cand = g_sim.cand < n ? g_sim.cand : 0;
        c = &g_sim.cands[cand];
        kind = 1;
        ux = c->dx;
        uy = c->dy;
        /* Power servo: the solver's raw is a geometric guess that regularly
         * dies short of the pocket (cue travel + thin-cut transfer loss).
         * Instead of modelling friction, re-sim the same aim with more power
         * until the engine itself says pot. */
        raw = c->raw + g_sim.raw_boost;
        if (raw > 1.0) raw = 1.0;
    } else {
        g_sim.stable = 0;
        return 0;
    }

    key_from(s, kind, cand, c, ux, uy, raw, &pending);
    if (g_sim.state == S_IDLE && key_eq(&pending, &g_sim.key)) g_sim.stable++;
    else if (!key_eq(&pending, &g_sim.key)) {
        g_sim.key = pending;
        g_sim.stable = 0;
    }

    /* Already simulated exactly this shot: the published trace is still the
     * answer.  Re-running would flicker between candidates and burn a core. */
    if (sim_done_has(&pending)) return 0;
    if (sim_bad_has(&pending)) return 0;    /* wedged the engine once already */
    /* Preview keys settle faster: 4 polls (~80 ms) so the line tracks the
     * stick; verdict keys keep the full 8-poll debounce. */
    if (g_sim.stable < (pending.kind == 0 ? 2 : 4)) return 0;
    if (now < g_sim.t_next) return 0;
    if (start(s, &pending, ux, uy, raw, 0, 0) != 0) {
        /* No cue struct to arm (ball in hand after a scratch) is not an engine
         * fault: counting it would disable the engine for the rest of the
         * match while the player is still placing the ball. */
        if (g_last_build_rc == -3) {
            g_sim.t_next = now + 0.5;
            return 0;
        }
        g_sim.fails++;
        g_sim.t_next = now + 0.5;
        if (g_sim.fails >= 5) {
            sim_server_stop();
            g_mode &= ~HUD_MODE_ENGINE;
            hud_log("sim: engine disabled after %d failures", g_sim.fails);
        }
        return 0;
    }
    {
        double cue_x = 0.0, cue_y = 0.0;
        for (int i = 0; i < 16; i++)
            if (s->b[i].id == 0 && s->b[i].state == 1) {
                cue_x = s->b[i].x; cue_y = s->b[i].y; break;
            }
        hud_log("sim: start kind=%s cand=%d target=%d raw=%.3f ticks<=%d "
                "rack=%08x ex=%.2f ey=%.2f dir=%.4f,%.4f cue=%.2f,%.2f k=%.1f",
                kind == 1 ? "verdict" : "preview", cand, pending.target,
                g_sim.cur_raw,
                /* start() chose this cap from g_run_dt; the old expression
                 * printed a fixed 8 s / 12 s that never matched what ran. */
                (int)(10.0 / g_run_dt),
                (unsigned)(pending.rack & 0xffffffffu), s->ex, s->ey,
                ux, uy, cue_x, cue_y, s->k_base);
    }
    return 0;
}

/* ---- probe ------------------------------------------------------------------ */

void hud_sim_probe(void) { g_probe_req = 1; }
int  hud_sim_probe_render_pending(void) { return g_probe_render; }

/* Called from draw_frame only while the probe asks for it: one clone from the
 * render thread, measured, so the discovery-thread choice can be justified with
 * a number instead of an argument. */
void hud_sim_probe_render_once(void)
{
    HudSnap s;
    double t0, t1;
    int ticks, rc;
    unsigned long dt_bits = 0;

    g_probe_render = 0;
    /* Two concurrent forked_detached calls (this one on the render thread and
     * a sim start on the discovery thread) race the payload's static child
     * state -- that is a crashed-page SIGSEGV.  The render-thread fork is a
     * boot-time measurement only; skip it the moment the server is trusted
     * (no fork to measure) or a sim is live. */
    if (g_srv_trusted || g_sim.state == S_RUNNING) return;
    if (hud_snapshot_read(&s) != 0) { hud_log("sim: probe P3 no snapshot"); return; }
    if (build(&s, 1.0, 0.0, 0.0, 0, 0) < 0) { hud_log("sim: probe P3 no clones"); return; }
    memcpy(&dt_bits, &g_dt, sizeof(dt_bits));
    ticks = 1;
    t0 = now_s();
    rc = sim_fork_detached((unsigned long)s.table,
                                   (void (*)(unsigned long, void *, int))g_step,
                                   SIM_CTX, (unsigned long)g_block,
                                   (unsigned long *)s.array, ticks, dt_bits, probe_hdr);
    t1 = now_s();
    if (rc != 0) { hud_log("sim: probe P3 refused (%d)", rc); return; }
    {
        volatile unsigned char *shm = (volatile unsigned char *)probe_hdr[0];
        int tries = 0;
        while (*(volatile int *)shm < 0 && tries++ < 50) {
            struct timespec ts = { 0, 5000000 };
            nanosleep(&ts, 0);
        }
        hud_log("sim: probe P3 clone_ms=%.1f status=%d", (t1 - t0) * 1000.0,
                *(volatile int *)shm);
    }
    step_loop_release(probe_hdr);
}

/* Run the matrix on the discovery thread: P0/P1 (a frozen rack must not move),
 * P2 (a real shot twice: determinism and the pot path), then hand P3 to the
 * render thread once. */
void hud_sim_probe_run(void)
{
    HudSnap s;
    double t0, t1;
    int rc, i;
    unsigned long dt_bits = 0;

    if (!g_step) g_step = scan_step((uintptr_t)hud_engine_base());
    if (!g_step) { hud_log("sim: probe: no step"); return; }
    if (hud_snapshot_read(&s) != 0) { hud_log("sim: probe: no snapshot"); return; }

    /* P0/P1: one tick, no velocity, no spin -- nothing may move. */
    if (build(&s, 1.0, 0.0, 0.0, 0, 0) < 0) { hud_log("sim: probe P0 no clones"); return; }
    memcpy(&dt_bits, &g_dt, sizeof(dt_bits));
    t0 = now_s();
    rc = sim_fork_detached((unsigned long)s.table,
                                   (void (*)(unsigned long, void *, int))g_step,
                                   SIM_CTX, (unsigned long)g_block,
                                   (unsigned long *)s.array, 1, dt_bits, probe_hdr);
    t1 = now_s();
    if (rc != 0) { hud_log("sim: probe P0 refused (%d)", rc); return; }
    {
        volatile unsigned char *shm = (volatile unsigned char *)probe_hdr[0];
        int tries = 0, st = -1;
        while (tries++ < 100) {
            st = *(volatile int *)shm;
            if (st >= 0) break;
            { struct timespec ts = { 0, 5000000 }; nanosleep(&ts, 0); }
        }
        hud_log("sim: probe P0 clone_ms=%.1f status=%d", (t1 - t0) * 1000.0, st);
        step_loop_release(probe_hdr);
    }

    /* P2: a real shot, twice, and the two runs must agree bit for bit. */
    double ref_x[16], ref_y[16];               /* run=1 finals, dt=1/60 */
    {
        int runs;
        uint64_t dig[2] = { 0, 0 };
        int pot[2] = { 0, 0 };
        int tks[2] = { 0, 0 };
        for (runs = 0; runs < 2; runs++) {
            int32_t id[16], stt[16];
            double bx[16], by[16];
            double t2, t3;
            volatile unsigned char *shm;

            if (build(&s, 1.0, 0.0, 0.5, 0, 0) < 0) { hud_log("sim: probe P2 no clones"); return; }
            t2 = now_s();
            rc = sim_fork_detached((unsigned long)s.table,
                                           (void (*)(unsigned long, void *, int))g_step,
                                           SIM_CTX, (unsigned long)g_block,
                                           (unsigned long *)s.array, 600, dt_bits, probe_hdr);
            t3 = now_s();
            if (rc != 0) { hud_log("sim: probe P2 refused (%d)", rc); return; }
            shm = (volatile unsigned char *)probe_hdr[0];
            {
                int tries = 0, st = -1;
                while (tries++ < 400) {
                    st = *(volatile int *)shm;
                    if (st >= 0) break;
                    { struct timespec ts = { 0, 5000000 }; nanosleep(&ts, 0); }
                }
                tks[runs] = st;
            }
            for (i = 0; i < 16; i++) {
                const unsigned char *b = (const unsigned char *)shm + 16 + (size_t)i * SIM_BALL;
                id[i] = ld_i32(b + SIM_ID_OFF);
                stt[i] = ld_i32(b + SIM_STATE_OFF);
                bx[i] = ld_f64(b + SIM_POS_OFF);
                by[i] = ld_f64(b + SIM_POS_OFF + 8);
                if (stt[i] == 4 && id[i] != 0) pot[runs]++;
            }
            dig[runs] = hud_digest_balls(id, stt, bx, by, 16);
            if (runs == 1) {
                memcpy(ref_x, bx, sizeof(ref_x));
                memcpy(ref_y, by, sizeof(ref_y));
            }
            hud_log("sim: probe P2 run=%d clone_ms=%.1f ticks=%d potted=%d",
                    runs, (t3 - t2) * 1000.0, tks[runs], pot[runs]);
            step_loop_release(probe_hdr);
        }
        hud_log("sim: probe P2 det=%d", dig[0] == dig[1] ? 1 : 0);
    }

    /* P4: the same shot at dt=1/30.  If the engine sub-steps internally the
     * finals match dt=1/60 exactly and half-speed sims are free; if not, the
     * deviation tells us what dt=1/30 costs. */
    {
        double dt30 = 1.0 / 30.0;
        unsigned long dt30_bits = 0;
        double t2, t3;
        volatile unsigned char *shm;
        double dev_max = 0.0;

        if (build(&s, 1.0, 0.0, 0.5, 0, 0) < 0) { hud_log("sim: probe P4 no clones"); return; }
        memcpy(&dt30_bits, &dt30, sizeof(dt30_bits));
        t2 = now_s();
        rc = sim_fork_detached((unsigned long)s.table,
                                       (void (*)(unsigned long, void *, int))g_step,
                                       SIM_CTX, (unsigned long)g_block,
                                       (unsigned long *)s.array, 600, dt30_bits, probe_hdr);
        t3 = now_s();
        if (rc != 0) { hud_log("sim: probe P4 refused (%d)", rc); return; }
        shm = (volatile unsigned char *)probe_hdr[0];
        {
            int tries = 0, stx = -1;
            while (tries++ < 400) {
                stx = *(volatile int *)shm;
                if (stx >= 0) break;
                { struct timespec ts = { 0, 5000000 }; nanosleep(&ts, 0); }
            }
            hud_log("sim: probe P4 dt30 ticks=%d clone_ms=%.1f",
                    stx, (t3 - t2) * 1000.0);
        }
        for (i = 0; i < 16; i++) {
            const unsigned char *b = (const unsigned char *)shm + 16 + (size_t)i * SIM_BALL;
            double dx = ld_f64(b + SIM_POS_OFF) - ref_x[i];
            double dy = ld_f64(b + SIM_POS_OFF + 8) - ref_y[i];
            double d = __builtin_sqrt(dx * dx + dy * dy);
            if (d > dev_max) dev_max = d;
        }
        hud_log("sim: probe P4 dev_max=%.3f units vs dt60%s", dev_max,
                dev_max < 0.001 ? " (identical)" : "");
        step_loop_release(probe_hdr);
    }
    /* P6: P4 proved the half-rate tick exact at raw=0.5.  The preview runs at
     * dt=1/30, so if that equivalence breaks as the cue gets faster, the
     * preview is the layer that goes wrong first -- and the answer is a
     * speed-dependent tick rate, not the power mapping.  One build, two runs. */
    {
        static const double raws[2] = { 0.80, 1.00 };
        for (int k = 0; k < 2; k++) {
            double a_x[16], a_y[16], b_x[16], b_y[16];
            double d60 = 1.0 / 60.0, d30 = 1.0 / 30.0, dev = 0.0;
            unsigned long bits60 = 0, bits30 = 0;
            volatile unsigned char *shm;
            int tks60 = -1, tks30 = -1;

            memcpy(&bits60, &d60, sizeof(bits60));
            memcpy(&bits30, &d30, sizeof(bits30));
            if (build(&s, 1.0, 0.0, raws[k], 0, 0) < 0) {
                hud_log("sim: probe P6 no clones");
                break;
            }
            for (int half = 0; half < 2; half++) {
                int tries = 0, stx = -1;
                unsigned long bits = half ? bits30 : bits60;
                if (sim_fork_detached((unsigned long)s.table,
                                      (void (*)(unsigned long, void *, int))g_step,
                                      SIM_CTX, (unsigned long)g_block,
                                      (unsigned long *)s.array, 900, bits,
                                      probe_hdr) != 0) {
                    hud_log("sim: probe P6 refused");
                    break;
                }
                shm = (volatile unsigned char *)probe_hdr[0];
                while (tries++ < 400) {
                    stx = *(volatile int *)shm;
                    if (stx >= 0) break;
                    { struct timespec ts = { 0, 5000000 }; nanosleep(&ts, 0); }
                }
                if (half) {
                    tks30 = stx;
                    for (i = 0; i < 16; i++) {
                        const unsigned char *b = (const unsigned char *)shm + 16
                                                 + (size_t)i * SIM_BALL;
                        b_x[i] = ld_f64(b + SIM_POS_OFF);
                        b_y[i] = ld_f64(b + SIM_POS_OFF + 8);
                    }
                } else {
                    tks60 = stx;
                    for (i = 0; i < 16; i++) {
                        const unsigned char *b = (const unsigned char *)shm + 16
                                                 + (size_t)i * SIM_BALL;
                        a_x[i] = ld_f64(b + SIM_POS_OFF);
                        a_y[i] = ld_f64(b + SIM_POS_OFF + 8);
                    }
                }
                step_loop_release(probe_hdr);
            }
            for (i = 0; i < 16; i++) {
                double dx = b_x[i] - a_x[i];
                double dy = b_y[i] - a_y[i];
                double d = __builtin_sqrt(dx * dx + dy * dy);
                if (d > dev) dev = d;
            }
            hud_log("sim: probe P6 raw=%.2f ticks=%d/%d dev=%.3f%s",
                    raws[k], tks60, tks30, dev,
                    dev < 0.001 ? " (identical)" : " DIVERGES");
        }
    }
    /* P5: persistent-server fidelity.  The same shot fresh-forked and then
     * run twice through ONE reused child; the server is only trusted when
     * all three agree (a reused child keeps engine globals mutated by its
     * previous run).  On success the server stays up and serves real sims;
     * otherwise every sim keeps paying the fork. */
    {
        unsigned long hdr5[2] = { 0, 0 };
        volatile unsigned char *shm5;
        double fx[16] = { 0 }, fy[16] = { 0 };
        double dev1 = 1.0, dev2 = 1.0;
        int tk_f = 0;

        g_run_dt = 0;                       /* compare at the ambient dt */
        if (g_srv_alive) {
            /* A previous probe already started (and kept) the server:
             * validate THAT one instead of leaking a second child. */
            hdr5[0] = g_hdr[0];
            hdr5[1] = g_hdr[1];
            rc = 0;
        } else {
            rc = step_loop_server_start((unsigned long)s.table,
                                        (void (*)(unsigned long, void *, int))g_step,
                                        hdr5);
        }
        if (rc != 0) {
            hud_log("sim: probe P5 server refused (%d)", rc);
        } else if (build(&s, 1.0, 0.0, 0.5, 0, 0) < 0) {
            hud_log("sim: probe P5 no clones");
            if (!g_srv_alive) step_loop_release(hdr5);
        } else {
            unsigned long dtb = 0;
            memcpy(&dtb, &g_dt, sizeof(dtb));
            if (sim_fork_detached((unsigned long)s.table,
                                  (void (*)(unsigned long, void *, int))g_step,
                                  SIM_CTX, (unsigned long)g_block,
                                  (unsigned long *)s.array, 600, dtb, probe_hdr) == 0) {
                volatile unsigned char *shmr = (volatile unsigned char *)probe_hdr[0];
                int tries = 0, stx = -1;
                while (tries++ < 400) {
                    stx = *(volatile int *)shmr;
                    if (stx >= 0) break;
                    { struct timespec ts = { 0, 5000000 }; nanosleep(&ts, 0); }
                }
                tk_f = stx;
                for (i = 0; i < 16; i++) {
                    const unsigned char *b = (const unsigned char *)shmr + 16
                                             + (size_t)i * SIM_BALL;
                    fx[i] = ld_f64(b + SIM_POS_OFF);
                    fy[i] = ld_f64(b + SIM_POS_OFF + 8);
                }
                step_loop_release(probe_hdr);
            }
            for (int run = 0; run < 2 && tk_f > 0; run++) {
                double dev = 0.0;
                int tries = 0, stx = -1;
                /* One build for all three runs.  Rebuilding re-reads the live
                 * ball positions, so a settling table feeds the reference and
                 * the server different racks and the probe measures the input
                 * instead of the child. */
                step_loop_server_submit(hdr5[0], g_block, (unsigned long)s.array,
                                        g_dt, 600);
                shm5 = (volatile unsigned char *)hdr5[0];
                while (tries++ < 400) {
                    stx = *(volatile int *)shm5;
                    if (stx >= 0) break;
                    { struct timespec ts = { 0, 5000000 }; nanosleep(&ts, 0); }
                }
                for (i = 0; i < 16 && stx >= 0; i++) {
                    const unsigned char *b = (const unsigned char *)shm5 + 16
                                             + (size_t)i * SIM_BALL;
                    double dx = ld_f64(b + SIM_POS_OFF) - fx[i];
                    double dy = ld_f64(b + SIM_POS_OFF + 8) - fy[i];
                    double d = __builtin_sqrt(dx * dx + dy * dy);
                    if (d > dev) dev = d;
                }
                if (run == 0) dev1 = dev; else dev2 = dev;
                hud_log("sim: probe P5 run=%d ticks=%d dev_max=%.3f", run, stx, dev);
            }
            if (tk_f > 0 && dev1 < 0.001 && dev2 < 0.001) {
                g_srv_trusted = 1;
                if (!g_srv_alive) {
                    g_srv_alive = 1;
                    g_hdr[0] = hdr5[0];
                    g_hdr[1] = hdr5[1];
                    g_shm = (volatile unsigned char *)hdr5[0];
                    pin_pid(hdr5[1]);
                }
                hud_log("sim: probe P5 trusted=1 (server kept, pid=%lu)", hdr5[1]);
            } else {
                if (g_srv_alive) sim_server_stop();   /* failed fidelity */
                else step_loop_release(hdr5);
                hud_log("sim: probe P5 trusted=0 (staying with fork-per-sim)");
            }
        }
    }
    g_probe_render = 1;
    hud_log("sim: probe verdict caller=discovery (P3 requested from the render thread)");
}
