/* pt_tolerate.c -- DOES THIS GAME SURVIVE BEING TRACED?
 *
 * The one unknown that gates the whole call-a-function route. PtraceLeave proves a
 * register write reaches a target without touching .text (ONLEAVE-PTRACE.md), and that is
 * exactly the primitive a Frida-shaped NativeFunction would be built on: set x0..x7, point
 * PC at the function, point x30 at a branch-to-self, CONT, read x0.
 *
 * Everything about that route is measured EXCEPT the one thing that can kill it: whether
 * this game notices a tracer. It has never been tried against the live game -- every
 * verification used pt_spin or btshape. README-hooker.md says the attach IS visible
 * (State: t, TracerPid) and that hiding it needs a kernel module. CONTROL-STATE.md
 * attributes the KPM route's death to its .text write and never settles whether a bare
 * tracer is ALSO refused.
 *
 * So this measures that and only that. It writes no register, arms no breakpoint, calls
 * nothing: it attaches, proves it can read the tracee's registers, lets it run, then holds
 * it stopped, and reports whether it is still there. Three outcomes, three responses:
 *
 *   SEIZE fails EPERM    -> the game already holds a tracer (TRACEME), so the whole route
 *                           is closed before anything else matters
 *   dies while traced    -> the anti-tamper watches for a tracer; the route is closed
 *                           unless the module masks proc_pid_status first
 *   survives the window  -> the route is open, and the NativeFunction is worth building
 *
 * THE CONTROL IS NOT OPTIONAL, and it is why there is a second binary. A probe that says
 * "alive" cannot be told from one blind to death, and a probe that says "died" cannot be
 * told from one that caused it. tolerance_check.sh therefore runs this against a benign
 * target where it must report BOTH outcomes -- survived while the target lives, and the
 * exit when the target is killed underneath it. An instrument that has never printed the
 * other answer is not an instrument.
 *
 * WHY THE STOPPED PHASE IS THE ONE THAT MATTERS. Phase A (attached but running) is the
 * cheap case. The route actually needs phase B: hold the thread stopped, write registers,
 * resume. A stopped thread is the state an anti-tamper is most likely to object to, so
 * measuring only phase A would understate the risk.
 *
 * NOT USED HERE: MDSCR_EL1 / DBGBCR*_EL1 (they panicked the phone), NT_ARM_HW_BREAK
 * (ENOSPC on this device). This is SETREGSET(NT_PRSTATUS) and nothing else.
 *
 * usage: pt_tolerate <pid> [window_secs] [hold_secs]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif

#define REGS_BYTES 272   /* measured: GETREGSET(NT_PRSTATUS) returns this on this device */
#define REG_PC 32

static const char *g_at = "startup";
static char g_why[200] = "did not finish";
static int g_rc = 99;

/* Every arm64 ptrace example uses PTRACE_GETREGS; it answers EIO here. The stage name is
 * carried so a failure says WHICH step failed rather than only that something did. */
static void report_exit(void)
{
    fprintf(stderr, "[pt_tolerate] rc=%d at %s: %s\n", g_rc, g_at, g_why);
}

static int pt_get(pid_t pid, uint64_t *r)
{
    struct iovec iov;
    memset(r, 0, REGS_BYTES);
    iov.iov_base = r;
    iov.iov_len = REGS_BYTES;
    return ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov) == -1 ? -1 : 0;
}

static int proc_exists(pid_t pid)
{
    char p[64];
    struct stat st;
    snprintf(p, sizeof p, "/proc/%d", (int)pid);
    return stat(p, &st) == 0;
}

/* What the anti-tamper would see if it looks. Printed at every phase boundary so the
 * difference between "TracerPid went 0 -> my pid" and "it stayed 0" is on the record
 * rather than inferred. */
static void sample_status(pid_t pid, const char *when)
{
    char p[64], line[256], state[32] = "?", tracer[32] = "?";
    FILE *f;
    snprintf(p, sizeof p, "/proc/%d/status", (int)pid);
    f = fopen(p, "r");
    if (!f) {
        printf("  status %-12s: <unreadable: process gone>\n", when);
        return;
    }
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "State:", 6))          sscanf(line + 6, " %31s", state);
        else if (!strncmp(line, "TracerPid:", 10)) sscanf(line + 10, " %31s", tracer);
    }
    fclose(f);
    printf("  status %-12s: State=%s TracerPid=%s\n", when, state, tracer);
}

/* The exit reason, as text. Distinguishing "exited 0" from "signalled 11" is the point:
 * this game's closed routes end CLEANLY -- no tombstone, no dmesg line -- and a clean exit
 * while traced is the signature of an anti-tamper, not of a fault. A crash would be a
 * different finding, so the two must not be reported the same way. */
static void describe(int status)
{
    if (WIFEXITED(status))
        printf("  EXIT: exited normally rc=%d  (clean -- the anti-tamper signature)\n",
               WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        printf("  EXIT: signal %d (%s)%s\n", WTERMSIG(status), strsignal(WTERMSIG(status)),
               WCOREDUMP(status) ? " core dumped (a CRASH, not a policy exit)" : " no core");
    else
        printf("  EXIT: unclassified status %#x\n", status);
}

enum { P_RUN, P_STOP, P_GONE, P_ERR };

static int poll_once(pid_t pid, int *st)
{
    int status;
    pid_t w = waitpid(pid, &status, WNOHANG);
    if (w == 0) return P_RUN;
    if (w < 0)  return proc_exists(pid) ? P_RUN : P_ERR;
    *st = status;
    if (WIFEXITED(status) || WIFSIGNALED(status)) return P_GONE;
    if (WIFSTOPPED(status)) return P_STOP;
    return P_RUN;
}

/* Watch for `secs`, reporting liveness every 5. Returns 1 if it died (and says how), 0 if
 * it survived the whole window. A traced process does not simply vanish -- it gets a
 * PTRACE_EVENT_EXIT stop first -- so the stop branch is not decoration: without it the
 * process would sit unreaped and /proc/<pid> would keep answering, and the probe would
 * report "alive" for a process that is already gone. */
static int watch(pid_t pid, int secs, const char *phase)
{
    int t, status = 0;
    for (t = 1; t <= secs; t++) {
        sleep(1);
        switch (poll_once(pid, &status)) {
        case P_GONE:
            printf("  t+%ds  GONE during %s\n", t, phase);
            describe(status);
            return 1;
        case P_ERR:
            printf("  t+%ds  waitpid failed AND /proc is gone during %s\n", t, phase);
            return 1;
        case P_STOP: {
            int ev = status >> 8;
            int sig = WSTOPSIG(status);
            if (ev == (SIGTRAP | (PTRACE_EVENT_EXIT << 8))) {
                printf("  t+%ds  PTRACE_EVENT_EXIT during %s\n", t, phase);
                ptrace(PTRACE_CONT, pid, NULL, NULL);
                if (waitpid(pid, &status, 0) > 0
                    && (WIFEXITED(status) || WIFSIGNALED(status))) {
                    describe(status);
                    return 1;
                }
            } else {
                /* FORWARD THE SIGNAL, DO NOT SWALLOW IT.
                 *
                 * PTRACE_CONT(pid, NULL, NULL) passes signal 0, which DISCARDS a pending
                 * signal -- the tracee never sees it, so its own SIGSEGV handler never
                 * runs. Measured here: resuming this way turned an ordinary fault into a
                 * once-per-second sig=11 storm, and the target then died. A tracer that
                 * eats signals is not a neutral observer, and it is exactly the shape an
                 * anti-debug check looks for.
                 *
                 * So re-deliver whatever stopped it. A group-stop is SIGSTOP/SIGTSTP and
                 * is NOT re-delivered -- doing so would wedge the tracee stopped. */
                int deliver = 0;
                if (sig != SIGSTOP && sig != SIGTSTP && sig != SIGTTIN && sig != SIGTTOU)
                    deliver = sig;
                printf("  t+%ds  stop sig=%d (%s) during %s -- %s\n", t, sig, strsignal(sig),
                       phase, deliver ? "forwarding it" : "group-stop, not forwarding");
                ptrace(PTRACE_CONT, pid, NULL, (void *)(long)deliver);
            }
            break;
        }
        default:
            if (t % 5 == 0 || t == secs) printf("  t+%ds  alive\n", t);
            break;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    pid_t pid;
    int window = 15, hold = 5, status = 0;
    uint64_t regs[34];

    setvbuf(stdout, NULL, _IONBF, 0);
    atexit(report_exit);

    if (argc < 2) {
        fprintf(stderr, "usage: %s <pid> [window_secs=15] [hold_secs=5]\n", argv[0]);
        return 2;
    }
    pid = (pid_t)atoi(argv[1]);
    if (argc > 2) window = atoi(argv[2]);
    if (argc > 3) hold = atoi(argv[3]);

    printf("pt_tolerate pid=%d window=%ds hold=%ds\n", (int)pid, window, hold);
    if (!proc_exists(pid)) {
        printf("RESULT: target not running at start -- nothing was measured\n");
        return 3;
    }
    sample_status(pid, "before");

    /* ---- attach ------------------------------------------------------------------ */
    g_at = "SEIZE";
    snprintf(g_why, sizeof g_why, "pid=%d", (int)pid);
    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(long)PTRACE_O_TRACEEXIT) == -1) {
        printf("  stage=seize FAILED: %s (errno=%d)\n", strerror(errno), errno);
        if (errno == EPERM)
            printf("RESULT: EPERM -- the game already holds a tracer (TRACEME); route CLOSED\n");
        else
            printf("RESULT: could not attach at all; route unavailable\n");
        if (errno == EPERM) { g_rc = 0; return 6; }
        g_rc = 1;
        return 1;
    }
    printf("  stage=seize            ok\n");

    g_at = "INTERRUPT";
    if (ptrace(PTRACE_INTERRUPT, pid, NULL, NULL) == -1) {
        printf("  stage=interrupt FAILED: %s\n", strerror(errno));
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        g_rc = 1;
        return 1;
    }
    if (waitpid(pid, &status, 0) < 0) {
        printf("  stage=interrupt+wait FAILED: %s\n", strerror(errno));
        g_rc = 1;
        return 1;
    }
    if (WIFEXITED(status) || WIFSIGNALED(status)) {
        printf("  the target died AT the attach stop:\n");
        describe(status);
        printf("RESULT: DIED on attach -- route CLOSED\n");
        g_rc = 0;
        return 5;
    }
    printf("  stage=interrupt+wait   ok\n");

    /* Prove the registers are actually readable before claiming anything later. An
     * unreadable register set would make every subsequent "alive" meaningless, because
     * the route needs SETREGSET and this is the same stop state. */
    g_at = "GETREGSET";
    if (pt_get(pid, regs) != 0) {
        printf("  stage=getregset FAILED: %s\n", strerror(errno));
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        g_rc = 1;
        return 1;
    }
    printf("  stage=getregset        ok   pc=%#" PRIx64 "  (registers readable)\n", regs[REG_PC]);
    sample_status(pid, "attach");

    /* ---- phase A: attached, but running ------------------------------------------- */
    g_at = "CONT (phase A)";
    if (ptrace(PTRACE_CONT, pid, NULL, NULL) == -1) {
        printf("  stage=cont FAILED: %s\n", strerror(errno));
        g_rc = 1;
        return 1;
    }
    printf("  stage=cont             ok\n");
    printf("PHASE A: running while attached (%ds)\n", window);
    if (watch(pid, window, "phase A")) {
        sample_status(pid, "dead-A");
        /* The CAUSE is not observable from here, and naming one would be the exact mistake
         * this repo keeps a retractions list for. A death while traced is the fact; an
         * external kill, a crash in the target and an anti-tamper response are all
         * compatible with it. The caller distinguishes them -- run this against a target
         * nobody else touches, and check logcat -b crash and dmesg for a tombstone. */
        printf("RESULT: DIED while traced (running) -- the route is CLOSED if that death "
               "was not caused by something else\n");
        printf("        cause not observable here: an external kill, a crash, and an "
               "anti-tamper response look the same from this probe\n");
        g_rc = 0;
        return 4;
    }
    sample_status(pid, "during-A");
    printf("  phase A survived %ds\n", window);

    /* ---- phase B: held stopped ----------------------------------------------------- */
    g_at = "INTERRUPT (phase B)";
    if (ptrace(PTRACE_INTERRUPT, pid, NULL, NULL) == -1) {
        printf("  stage=interrupt(hold) FAILED: %s\n", strerror(errno));
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        g_rc = 1;
        return 1;
    }
    if (waitpid(pid, &status, 0) < 0 || WIFEXITED(status) || WIFSIGNALED(status)) {
        printf("  target gone at the second stop\n");
        if (!WIFEXITED(status) && !WIFSIGNALED(status)) printf("  waitpid: %s\n", strerror(errno));
        else describe(status);
        printf("RESULT: DIED when stopped -- route CLOSED\n");
        g_rc = 0;
        return 5;
    }
    printf("  stage=interrupt(hold)  ok\n");
    printf("PHASE B: HELD STOPPED (%ds) -- the state the route actually needs\n", hold);
    sample_status(pid, "held");
    if (watch(pid, hold, "phase B")) {
        sample_status(pid, "dead-B");
        printf("RESULT: DIED while held stopped -- route CLOSED\n");
        g_rc = 0;
        return 4;
    }
    printf("  phase B survived %ds\n", hold);

    /* ---- detach and confirm it keeps living ---------------------------------------- */
    /* DETACH ONLY -- no CONT first. PTRACE_DETACH requires the tracee to be in a
     * ptrace-stop, and PTRACE_CONT resumes it, so CONT-then-DETACH fails ESRCH with the
     * target alive and healthy. Measured: that produced "stage=detach FAILED: No such
     * process" immediately after phase B reported the thread alive and stopped. DETACH
     * resumes the tracee itself, so it is the whole operation. */
    g_at = "DETACH";
    snprintf(g_why, sizeof g_why, "pid=%d", (int)pid);
    if (ptrace(PTRACE_DETACH, pid, NULL, NULL) == -1) {
        printf("  stage=detach FAILED: %s\n", strerror(errno));
        g_rc = 1;
        return 1;
    }
    printf("  stage=detach           ok\n");
    sample_status(pid, "detached");
    sleep(2);
    if (!proc_exists(pid)) {
        printf("RESULT: DIED shortly after detach -- route CLOSED\n");
        g_rc = 0;
        return 4;
    }

    printf("RESULT: SURVIVED -- attach, running, held-stopped and detach all tolerated.\n");
    printf("        A NativeFunction-shaped call is worth building on this target.\n");
    g_rc = 0;
    return 0;
}
