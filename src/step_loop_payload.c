/* step_loop_payload.c -- drive the engine's own step() N times, in-process.
 *
 * WHY THIS EXISTS.  sample_traj's --zero-write mode is exact but spends one
 * ptrace stop + register restore per physics tick, and a shot is ~140 ticks.
 * The engine's step is a plain function; a payload loaded with Call.load_so can
 * run the whole loop inside the target and pay the ptrace cost once.
 *
 * HOW THE CLONES GET SEEN.  Step builds its ball list by copying pointers out of
 * the game's ball-pointer array into stack buffers each tick.  The array is not
 * a field of any object we can clone, so the payload temporarily writes the
 * clone pointers into it and restores the real ones before returning.  It runs
 * on the physics thread, so the game's own step cannot run while they are
 * swapped.  The real ball structs are never written.
 *
 * ctx layout (matches what pt_call writes): [0] gate byte, [8] dt, [0x10]
 * accumulated time.  The gate and dt are re-armed every tick exactly as
 * pt_call does.  Imports nothing: no relocation to resolve, no GOT.
 */

#define NBALLS 16
#define BALL 0x180
#define STATE_OFF 0xa4
#define VEL_OFF 0x30
#define POS_OFF 0x20

/* Per-tick trajectory recording.
 *
 * The host used to draw the shot as three analytic straight segments, because
 * nothing ever told it where the balls actually went.  The child runs the real
 * integrator, so it can just record each tick's positions and hand back the
 * curve the engine produced -- cushion bounces, cut-induced curvature, spin
 * bend and all.
 *
 * One record per tick per ball: two doubles.  A full-power break settles in
 * ~150 ticks, so 512 slots is generous, and the child stops early on rest.
 */
#define TRACE_TICKS 1024
#define TRACE_REC (2 * sizeof(double))

/* Abort word: byte 12 of the header, unused by both the detached and the
 * server page (status at +0, heartbeat at +4, finals at +16).  The parent sets
 * it to 1 to make the child stop at the next tick instead of running the shot
 * out -- a superseded preview should cost one tick, not 400 ms. */
#define ABORT_OFF 12
#define TRACE_OFF (16 + NBALLS * BALL)
#define TRACE_BYTES (TRACE_TICKS * NBALLS * TRACE_REC)

static int ball_moving(const unsigned char *b)
{
    if (*(volatile int *)(b + STATE_OFF) == 4)       /* pocketed chute: skip */
        return 0;
    volatile double *v = (volatile double *)(b + VEL_OFF);
    return v[0] > 0.5 || v[0] < -0.5 || v[1] > 0.5 || v[1] < -0.5;
}

static void trace_tick(unsigned char *shm, int tick, const unsigned char *clones)
{
    unsigned char *rec;
    if (tick < 0 || tick >= TRACE_TICKS)
        return;
    rec = shm + TRACE_OFF + (unsigned long)tick * NBALLS * TRACE_REC;
    for (int i = 0; i < NBALLS; i++) {
        const unsigned char *b = clones + (unsigned long)i * BALL;
        volatile double *p = (volatile double *)(b + POS_OFF);
        double x = p[0], y = p[1];
        unsigned long off = (unsigned long)i * TRACE_REC;
        /* copy by hand: this object imports nothing. */
        for (int k = 0; k < 8; k++) {
            rec[off + k] = ((unsigned char *)&x)[k];
            rec[off + 8 + k] = ((unsigned char *)&y)[k];
        }
    }
}

int step_loop(unsigned long table,
              void (*step)(unsigned long, void *, int),
              unsigned char *ctx,
              unsigned long clones,
              unsigned long *array,
              int ticks,
              unsigned long dt_bits)
{
    union { unsigned long u; double d; } conv;
    unsigned long saved[NBALLS];
    unsigned char *base = (unsigned char *)clones;
    volatile unsigned char *gate = ctx;
    volatile double *dtp = (volatile double *)(ctx + 8);
    int i, ran = 0;

    if (!table || !step || !ctx || !clones || !array || ticks <= 0)
        return -3;

    for (i = 0; i < NBALLS; i++) {
        saved[i] = array[i];
        if (!saved[i]) {
            for (int j = 0; j < i; j++)          /* restore what was replaced */
                array[j] = saved[j];
            return -1;
        }
    }

    conv.u = dt_bits;
    for (i = 0; i < NBALLS; i++)
        array[i] = clones + (unsigned long)i * BALL;

    for (int t = 0; t < ticks; t++) {
        *gate = 1;
        *dtp = conv.d;
        step(table, ctx, 0);
        ran++;
        if (t >= 4) {
            int moving = 0;
            for (i = 0; i < NBALLS; i++) {
                if (ball_moving(base + (unsigned long)i * BALL)) {
                    moving = 1;
                    break;
                }
            }
            if (!moving)
                break;
        }
    }

    for (i = 0; i < NBALLS; i++)
        array[i] = saved[i];
    return ran;
}

/* ---------------------------------------------------------------------------
 * Forked variant: the swap and the whole step loop run in a forked child.
 *
 * The child's pages are copy-on-write, so everything the engine does on a pot
 * (re-parenting ball+0x18 to the Table, setVertexZ:, removing the visual ball)
 * lands in the child and dies with it.  The parent's ball array, ball structs
 * and render nodes are never touched -- not even for the duration of the call.
 * Collisions stay exact because the child runs the engine's own step on the
 * engine's own structs.
 *
 * The child reports through an anonymous MAP_SHARED page: final clones at +16
 * and the tick count at +0.  Raw syscalls only; exit_group skips atexit/ART
 * teardown in the child.
 * ------------------------------------------------------------------------- */
#define SYS_mmap        222
#define SYS_munmap      215
#define SYS_clone       220
#define SYS_wait4       260
#define SYS_kill        129
#define SYS_exit_group   94
#define SYS_nanosleep   101
#define SYS_prctl       157

#define SIGCHLD    17
#define SIGKILL     9
#define WNOHANG     1
#define PROT_RW     3
#define MAP_SHARED_ANON 0x21

#define SHM_SIZE (TRACE_OFF + TRACE_BYTES)
#define WAIT_TRIES 10000          /* 10 s at 1 ms */

static long syscall6(long n, long a, long b, long c, long d, long e, long f)
{
    register long x8 asm("x8") = n;
    register long x0 asm("x0") = a;
    register long x1 asm("x1") = b;
    register long x2 asm("x2") = c;
    register long x3 asm("x3") = d;
    register long x4 asm("x4") = e;
    register long x5 asm("x5") = f;
    asm volatile("svc #0"
                 : "+r"(x0)
                 : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                 : "memory");
    return x0;
}

static void copy_bytes(unsigned char *dst, const unsigned char *src, int n)
{
    for (int i = 0; i < n; i++)
        dst[i] = src[i];
}

static int child_step(unsigned long table,
                      void (*step)(unsigned long, void *, int),
                      unsigned char *ctx,
                      const unsigned char *clones,
                      unsigned long *array,
                      int ticks,
                      unsigned long dt_bits,
                      volatile unsigned char *shm)
{
    union { unsigned long u; double d; } conv;
    volatile unsigned char *gate = ctx;
    volatile double *dtp = (volatile double *)(ctx + 8);
    int i, ran = 0;

    conv.u = dt_bits;
    for (i = 0; i < NBALLS; i++)
        array[i] = (unsigned long)clones + (unsigned long)i * BALL;

    /* Tick 0 is the pre-shot rack: it shows where everything started, so the
     * drawn curve begins at the ball rather than one step after it. */
    trace_tick((unsigned char *)shm, 0, clones);

    for (int t = 0; t < ticks; t++) {
        *gate = 1;
        *dtp = conv.d;
        step(table, ctx, 0);
        ran++;
        trace_tick((unsigned char *)shm, ran, clones);
        /* Heartbeat for the in-HUD stall detector (hud_sim.c polls shm+4).
         * Unused by the host verifier, which only reads shm+0. */
        *(volatile int *)(shm + 4) = ran;
        /* Superseded: stop here.  The finals below are still the state at this
         * tick, so a caller that ignores the abort cannot read uninitialised
         * memory -- it just gets a short run. */
        if (*(volatile int *)(shm + ABORT_OFF))
            break;
        if (t >= 4) {
            int moving = 0;
            /* Slots the caller parked off the table are not part of the shot:
             * out there the engine's own physics keeps them twitching, and
             * counting them meant the run never stopped early -- every sim
             * burned its full cap, which cut long shots short. */
            unsigned parked = *(volatile unsigned *)(ctx + 0x20);
            for (i = 0; i < NBALLS; i++) {
                if (parked & (1u << i))
                    continue;
                if (ball_moving(clones + (unsigned long)i * BALL)) {
                    moving = 1;
                    break;
                }
            }
            if (!moving)
                break;
        }
    }

    copy_bytes((unsigned char *)shm + 16, clones, NBALLS * BALL);
    asm volatile("dmb ish" ::: "memory");
    *(volatile int *)shm = ran;
    return ran;
}

int step_loop_forked(unsigned long table,
                     void (*step)(unsigned long, void *, int),
                     unsigned char *ctx,
                     unsigned long clones,
                     unsigned long *array,
                     int ticks,
                     unsigned long dt_bits,
                     unsigned char *out)
{
    volatile unsigned char *shm;
    long pid, shm_addr, r;
    int status = 0;

    if (!table || !step || !ctx || !clones || !array || !out || ticks <= 0)
        return -3;

    shm_addr = syscall6(SYS_mmap, 0, SHM_SIZE, PROT_RW,
                        MAP_SHARED_ANON, -1, 0);
    if (shm_addr < 0 && shm_addr > -4096)
        return -2;
    shm = (volatile unsigned char *)shm_addr;
    *(volatile int *)shm = -1;

    pid = syscall6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        int ran = child_step(table, step, ctx, (const unsigned char *)clones,
                             array, ticks, dt_bits, shm);
        syscall6(SYS_exit_group, ran & 0xff, 0, 0, 0, 0, 0);
        for (;;) { }
    }
    if (pid < 0) {
        syscall6(SYS_munmap, shm_addr, SHM_SIZE, 0, 0, 0, 0);
        return (int)pid;
    }

    for (int i = 0; i < WAIT_TRIES; i++) {
        r = syscall6(SYS_wait4, pid, (long)&status, WNOHANG, 0, 0, 0);
        if (r == pid)
            break;
        long ts[2] = { 0, 1000000 };
        syscall6(SYS_nanosleep, (long)ts, 0, 0, 0, 0, 0);
    }
    if (r != pid) {
        syscall6(SYS_kill, pid, SIGKILL, 0, 0, 0, 0);
        syscall6(SYS_wait4, pid, (long)&status, 0, 0, 0, 0);
        syscall6(SYS_munmap, shm_addr, SHM_SIZE, 0, 0, 0, 0);
        return -4;                              /* child did not finish */
    }
    asm volatile("dmb ish" ::: "memory");

    if ((status & 0x7f) != 0) {                 /* killed by a signal */
        int sig = status & 0x7f;
        syscall6(SYS_munmap, shm_addr, SHM_SIZE, 0, 0, 0, 0);
        return -(100 + sig);
    }
    int ran = *(volatile int *)shm;
    copy_bytes(out, (const unsigned char *)shm + 16, NBALLS * BALL);
    syscall6(SYS_munmap, shm_addr, SHM_SIZE, 0, 0, 0, 0);
    if (ran < 0)
        return -5;                              /* child never wrote */
    return ran;
}

/* ---------------------------------------------------------------------------
 * Detached variant: the parent returns as soon as the child is cloned.
 *
 * step_loop_forked holds the physics thread inside the call for the whole
 * integration (~1 s), which is a visible freeze if the HUD asks repeatedly.
 * Here the parent publishes the shared page and the child's pid into a header
 * buffer the caller owns (`out`) and returns 0 within microseconds.  The
 * caller polls the status word from outside; the child's final clones land in
 * the shared page at +16.  The engine keeps stepping the real rack in the
 * parent while the child integrates its own copy, which is safe for the same
 * reason the waiting variant is: the child's pages are copy-on-write.
 *
 * One detached run per loaded image.  A child that outlived its request is
 * reaped (and killed) at the start of the next detached run, and
 * step_loop_release() does the same on demand, so a caller that polls until
 * the status flips and then releases leaves neither a zombie nor a page.
 *
 * Header layout (`out`): [0] shared page, [8] child pid; a zero page means
 * there is nothing to release.  Status word at shm+0: -1 while running, then
 * the tick count; finals at shm+16.
 * ------------------------------------------------------------------------- */
static long g_shm;
static long g_child;

/* Ask a running child to stop, and do not kill it.
 *
 * SIGKILL is the obvious way to drop a child and it is what this used to do.
 * It is also the one thing that must not happen while the child is inside the
 * engine's step(): the engine holds locks that the game's own threads take,
 * and a child killed while holding one leaves the render thread waiting on a
 * lock that will never be released -- the game keeps running but stops
 * drawing.  So: set the abort word that child_step polls after every tick,
 * wait a bounded time for the child to exit by itself, and if it still has
 * not come back, walk away from it.  An abandoned child keeps its page and
 * its pid, costs a few MB, and cannot touch the parent's memory.
 *
 * Returns 0 when the child is gone, 1 when it was abandoned. */
static int stop_child(long pid, long shm_addr, int ms)
{
    int status = 0;
    long r;
    long ts[2] = { 0, 1000000 };

    if (!pid) return 0;
    r = syscall6(SYS_wait4, pid, (long)&status, WNOHANG, 0, 0, 0);
    if (r == pid) return 0;                     /* already gone */
    if (shm_addr) {
        *(volatile int *)((unsigned char *)shm_addr + ABORT_OFF) = 1;
        asm volatile("dmb ish" ::: "memory");
    }
    for (int i = 0; i < ms; i++) {
        r = syscall6(SYS_wait4, pid, (long)&status, WNOHANG, 0, 0, 0);
        if (r == pid) return 0;
        syscall6(SYS_nanosleep, (long)ts, 0, 0, 0, 0, 0);
    }
    return 1;                                   /* abandoned, still running */
}

static void reap_last(void)
{
    if (g_child) {
        stop_child(g_child, g_shm, 250);
        g_child = 0;
    }
    if (g_shm) {
        syscall6(SYS_munmap, g_shm, SHM_SIZE, 0, 0, 0, 0);
        g_shm = 0;
    }
}

int step_loop_forked_detached(unsigned long table,
                              void (*step)(unsigned long, void *, int),
                              unsigned char *ctx,
                              unsigned long clones,
                              unsigned long *array,
                              int ticks,
                              unsigned long dt_bits,
                              unsigned long *out)
{
    volatile unsigned char *shm;
    long pid, shm_addr;

    if (!table || !step || !ctx || !clones || !array || !out || ticks <= 0)
        return -3;

    reap_last();

    shm_addr = syscall6(SYS_mmap, 0, SHM_SIZE, PROT_RW,
                        MAP_SHARED_ANON, -1, 0);
    if (shm_addr < 0 && shm_addr > -4096)
        return -2;
    shm = (volatile unsigned char *)shm_addr;
    *(volatile int *)shm = -1;

    pid = syscall6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        child_step(table, step, ctx, (const unsigned char *)clones,
                   array, ticks, dt_bits, shm);
        syscall6(SYS_munmap, shm_addr, SHM_SIZE, 0, 0, 0, 0);
        syscall6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
        for (;;) { }
    }
    if (pid < 0) {
        syscall6(SYS_munmap, shm_addr, SHM_SIZE, 0, 0, 0, 0);
        return (int)pid;
    }

    out[0] = (unsigned long)shm_addr;
    out[1] = (unsigned long)pid;
    asm volatile("dmb ish" ::: "memory");
    g_shm = shm_addr;
    g_child = pid;
    return 0;
}

/* Reap the child and free its shared page.  Returns 0 when the child had
 * already finished, 1 when it had to be abandoned (still running after the
 * abort grace period -- never killed, see stop_child), -1 when the header
 * held nothing (already released), -3 on a bad pointer.  Safe to call twice. */
int step_loop_release(unsigned long *out)
{
    int killed;
    long shm_addr, pid;

    if (!out)
        return -3;
    shm_addr = (long)out[0];
    pid = (long)out[1];
    if (!shm_addr || !pid)
        return -1;

    killed = stop_child(pid, shm_addr, 500);
    syscall6(SYS_munmap, shm_addr, SHM_SIZE, 0, 0, 0, 0);
    out[0] = 0;
    out[1] = 0;
    if (g_child == pid) {
        g_child = 0;
        g_shm = 0;
    }
    return killed;
}

/* ---- persistent sim server -------------------------------------------------
 *
 * The per-sim fork costs ~110-180 ms (COW page-table copy of the whole game).
 * This mode forks ONE child that serves requests off the shared page: the
 * parent posts a fresh clone block + ctx + dt + ticks, the child copies them
 * into its own COW-private buffers, runs the very same child_step inner loop,
 * and publishes finals/trace/status exactly like a detached child (status at
 * +0, heartbeat at +4, finals at +16, trace at TRACE_OFF), so the parent's
 * poll/harvest code is unchanged.
 *
 * FIDELITY: a reused child keeps engine globals mutated by earlier runs.
 * Whether that matters is an empirical question -- hud_sim's probe P5 runs the
 * same shot through the server twice and fresh-forked once and only trusts
 * the server when all three agree byte-for-byte.  Until P5 passes, callers
 * must use the per-sim fork.
 * ------------------------------------------------------------------------- */
#define SRV_BLOCK_OFF (SHM_SIZE)                    /* request area base     */
#define SRV_REQ_OFF   (SRV_BLOCK_OFF)               /* int: request counter  */
#define SRV_DONE_OFF  (SRV_BLOCK_OFF + 4)           /* int: completed counter*/
#define SRV_CLONES_OFF (SRV_BLOCK_OFF + 8)          /* NBALLS*BALL           */
#define SRV_CTX_OFF   (SRV_CLONES_OFF + NBALLS * BALL)
#define SRV_ARRAY_OFF (SRV_CTX_OFF + 0x40)          /* unsigned long         */
#define SRV_DT_OFF    (SRV_ARRAY_OFF + 8)           /* double                */
#define SRV_TICKS_OFF (SRV_DT_OFF + 8)              /* int                   */
#define SRV_SHM_SIZE  (SRV_TICKS_OFF + 8)

static unsigned char srv_clones[NBALLS * BALL];     /* child-private (COW)   */
static unsigned char srv_ctx[0x40];

static void srv_loop(unsigned long table,
                     void (*step)(unsigned long, void *, int),
                     volatile unsigned char *shm)
{
    int last = 0;
    long ts[2] = { 0, 200000 };                     /* 0.2 ms idle poll      */

    for (;;) {
        int seq = *(volatile int *)(shm + SRV_REQ_OFF);
        if (seq == last) {
            syscall6(SYS_nanosleep, (long)ts, 0, 0, 0, 0, 0);
            continue;
        }
        last = seq;
        copy_bytes(srv_clones, (const unsigned char *)shm + SRV_CLONES_OFF,
                   NBALLS * BALL);
        copy_bytes(srv_ctx, (const unsigned char *)shm + SRV_CTX_OFF, 0x40);
        {
            unsigned long *array =
                (unsigned long *)(*(volatile unsigned long *)(shm + SRV_ARRAY_OFF));
            union { unsigned long u; double d; } conv;
            int ticks = *(volatile int *)(shm + SRV_TICKS_OFF);
            conv.d = *(volatile double *)(shm + SRV_DT_OFF);
            for (int i = 0; i < NBALLS; i++)
                array[i] = (unsigned long)srv_clones + (unsigned long)i * BALL;
            child_step(table, step, srv_ctx, srv_clones, array,
                       ticks > 0 ? ticks : 1, conv.u, shm);
        }
        asm volatile("dmb ish" ::: "memory");
        *(volatile int *)(shm + SRV_DONE_OFF) = last;
    }
}

/* Fork the server once.  out = [shared page, child pid].  0 on success. */
int step_loop_server_start(unsigned long table,
                           void (*step)(unsigned long, void *, int),
                           unsigned long *out)
{
    volatile unsigned char *shm;
    long pid, shm_addr;

    if (!table || !step || !out)
        return -3;

    shm_addr = syscall6(SYS_mmap, 0, SRV_SHM_SIZE, PROT_RW,
                        MAP_SHARED_ANON, -1, 0);
    if (shm_addr < 0 && shm_addr > -4096)
        return -2;
    shm = (volatile unsigned char *)shm_addr;
    *(volatile int *)shm = -1;                      /* nothing running       */
    *(volatile int *)(shm + SRV_REQ_OFF) = 0;
    *(volatile int *)(shm + SRV_DONE_OFF) = 0;

    pid = syscall6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        /* Die with the game: an orphaned server would spin on its request
         * page forever (the MAP_SHARED region outlives the parent). */
        syscall6(SYS_prctl, 1 /*PR_SET_PDEATHSIG*/, 9 /*SIGKILL*/, 0, 0, 0, 0);
        srv_loop(table, step, shm);
        syscall6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
        for (;;) { }
    }
    if (pid < 0) {
        syscall6(SYS_munmap, shm_addr, SRV_SHM_SIZE, 0, 0, 0, 0);
        return (int)pid;
    }
    out[0] = (unsigned long)shm_addr;
    out[1] = (unsigned long)pid;
    asm volatile("dmb ish" ::: "memory");
    return 0;
}

/* Post one request.  Returns 0 once submitted; completion is polled through
 * the legacy +0 status word exactly like a detached child. */
int step_loop_server_submit(unsigned long shm_addr,
                            const unsigned char *block,   /* clones + ctx */
                            unsigned long array,
                            double dt, int ticks)
{
    volatile unsigned char *shm = (volatile unsigned char *)shm_addr;
    union { unsigned long u; double d; } conv;
    int seq;

    if (!shm_addr || !block || ticks <= 0)
        return -3;
    conv.d = dt;
    copy_bytes((unsigned char *)shm + SRV_CLONES_OFF, block, NBALLS * BALL);
    copy_bytes((unsigned char *)shm + SRV_CTX_OFF, block + NBALLS * BALL, 0x40);
    *(volatile unsigned long *)(shm + SRV_ARRAY_OFF) = array;
    *(volatile double *)(shm + SRV_DT_OFF) = dt;
    *(volatile int *)(shm + SRV_TICKS_OFF) = ticks;
    *(volatile int *)(shm + ABORT_OFF) = 0;         /* clear a stale abort   */
    *(volatile int *)shm = -1;                      /* request in flight     */
    asm volatile("dmb ish" ::: "memory");
    seq = *(volatile int *)(shm + SRV_REQ_OFF) + 1;
    *(volatile int *)(shm + SRV_REQ_OFF) = seq;
    asm volatile("dmb ish" ::: "memory");
    return 0;
}

/* Ask the child serving this page to stop at its next tick.  Works for both
 * the detached and the server page (same header layout).  The caller still
 * waits for the status word to go non-negative: the child publishes the state
 * it reached, and only then is the page safe to reuse. */
int step_loop_abort(unsigned long shm_addr)
{
    if (!shm_addr)
        return -3;
    *(volatile int *)((unsigned char *)shm_addr + ABORT_OFF) = 1;
    asm volatile("dmb ish" ::: "memory");
    return 0;
}
