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

static int ball_moving(const unsigned char *b)
{
    if (*(volatile int *)(b + STATE_OFF) == 4)       /* pocketed chute: skip */
        return 0;
    volatile double *v = (volatile double *)(b + VEL_OFF);
    return v[0] > 0.5 || v[0] < -0.5 || v[1] > 0.5 || v[1] < -0.5;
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

#define SIGCHLD    17
#define SIGKILL     9
#define WNOHANG     1
#define PROT_RW     3
#define MAP_SHARED_ANON 0x21

#define SHM_SIZE (NBALLS * BALL + 16)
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

    for (int t = 0; t < ticks; t++) {
        *gate = 1;
        *dtp = conv.d;
        step(table, ctx, 0);
        ran++;
        if (t >= 4) {
            int moving = 0;
            for (i = 0; i < NBALLS; i++) {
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
