/* Minimal fork viability probe, run on the physics thread via Call.

   clone(SIGCHLD, 0, 0, 0, 0, 0) is the fork-equivalent; the child writes its
   result through the exit status, so no shared memory is needed.  The parent
   waits with WNOHANG and kills the child on timeout.  Freestanding: raw
   syscalls only, so nothing here can touch ART, binder, or libc atfork paths.
*/
#define SYS_clone       220
#define SYS_wait4       260
#define SYS_kill        129
#define SYS_exit_group   94
#define SYS_nanosleep   101

#define SIGCHLD 17
#define SIGKILL  9
#define WNOHANG   1

static long sys6(long n, long a, long b, long c, long d, long e, long f)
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

int fork_probe(void)
{
    long pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        sys6(SYS_exit_group, 42, 0, 0, 0, 0, 0);
        for (;;) { }
    }
    if (pid < 0)
        return (int)pid;

    int status = 0;
    long r = 0;
    for (int i = 0; i < 200; i++) {
        r = sys6(SYS_wait4, pid, (long)&status, WNOHANG, 0, 0, 0);
        if (r == pid)
            break;
        long ts[2] = { 0, 1000000 };
        sys6(SYS_nanosleep, (long)ts, 0, 0, 0, 0, 0);
    }
    if (r != pid) {
        sys6(SYS_kill, pid, SIGKILL, 0, 0, 0, 0);
        sys6(SYS_wait4, pid, (long)&status, 0, 0, 0, 0);
        return -999;            /* child never exited */
    }
    return (status >> 8) & 0xff; /* 42 on success */
}
