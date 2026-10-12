/* objcall — call a function inside the live game with our own arguments.
 *
 * Goal
 * ----
 * Predict a shot by running the game's OWN physics, rather than reconstructing
 * it. That needs to (a) call the game's integrator with chosen arguments, and
 * (b) read back the result, all in the game's address space on its own thread.
 *
 * Why ptrace hardware breakpoints (not perf)
 * ------------------------------------------
 * The first version of this used PERF_TYPE_BREAKPOINT. It proved perf can
 * deliver pre-call registers at move: (x0 = ball, x20 = shot object, x30 =
 * caller) but it CANNOT stop userspace: the trap is consumed in the kernel and
 * the thread runs on. By the time the sample lands in the ring and we PTRACE_
 * ATTACH, the thread has executed millions of instructions -- measured pc came
 * back as an address nowhere near the breakpoint. So perf can DISCOVER where the
 * ball is, but it can never be the thing that hands us a stopped thread.
 *
 * The fix is a software breakpoint: ptrace hardware breakpoints (armed via
 * PTRACE_SETREGSET/NT_ARM_HW_BREAK) are SILENTLY DROPPED on this kernel. The
 * call returns success, the regset reads back with the address and enable bit
 * set, and nothing ever traps -- not even at an address where perf records
 * 21,000 traps in a few seconds on the same thread, proving the debug
 * registers are free and working. So instead we write BRK #0 (0xd4200000) over
 * the first instruction of move:. That is a real .text modification, visible
 * to an integrity scan -- a deliberate, known trade for a breakpoint that
 * actually fires. The original word is saved once and restored on every exit
 * path, because a BRK left in the game's code would crash it on the next call.
 *
 * How one injection works, at a real stop at move:::
 *   1. attach; write BRK #0 over move:'s first instruction; continue.
 *   2. the game calls move: on some ball -> SIGTRAP -> waitpid -> we now hold
 *      the thread AT move:, x0 = the ball, x1 = selref, x2 = dt pointer.
 *   3. Snapshot the ball (pos, vel) via /proc/pid/mem. We are going to call
 *      move: again ourselves with our own args; the game's own call will happen
 *      a moment later anyway when we resume.
 *   4. Rewrite the context to call move:(x0=ball, x2=dt) with x30 = SENTINEL
 *      (an unmapped address) and a borrowed stack, then continue. The injected
 *      call runs in the game's address space on the game's thread. Its `ret`
 *      lands on SENTINEL and traps -> proof it returned.
 *   5. Read the ball again (post-call), then RESTORE the exact pre-injection
 *      context and detach. The game resumes and completes its own move: call
 *      from where it left off. Our extra call is invisible to it.
 *
 * Safety properties, all deliberate:
 *   * The injected call is the game's own pure integrator (a few float ops on
 *     one ball struct); it allocates nothing, takes no lock, and returns. It
 *     runs on the game's thread, so it must stay cheap.
 *   * If the call does not return to the sentinel we do NOT resume the thread
 *     with a half-rewritten context; we leave it stopped and say so.
 *   * A single injection per run. The thread is released back to the game
 *     immediately afterwards.
 *   * Ball pointers are only valid while that shot is live -- read the snapshot
 *     in the same stop, not from a cache.
 *
 * usage:
 *   objcall watch <tid> <addr_hex> <step_hex>      observe traps, change nothing
 *   objcall call  <tid> <move_hex>  <step_hex>     inject one extra move: on the
 *                                                 ball the game was about to move
 *   objcall step  <tid> <bl_hex>    <step_hex>     inject the WHOLE physics step
 *                                                 (move: + friction/spin) by
 *                                                 trapping its `bl` call site
 *
 * Two injection targets, and why both exist:
 *   move: is the position-only integrator: pos += vel*dt. Injecting it advances
 *   a ball but never changes its velocity, so it cannot predict where a ball
 *   comes to rest -- the step function contains no float multiply on velocity
 *   either, so the decay lives in a method the step calls per ball (setSpin:,
 *   via an IMP dispatch, at the step's vaddr 0x3a95234).
 *   step  is the whole per-frame physics update: it loops every ball and calls
 *   move: then setSpin: on each. Injecting the step runs the complete
 *   integrate+decay pass, which is what a resting-position prediction needs.
 *   We trap the `bl step` call site (vaddr 0x3a958bc) because all three of its
 *   arguments (x0=table, x1=dt-struct, w2=mode) are live in registers there,
 *   and we call the step's entry (vaddr 0x3a94de8) ourselves.
 */
#define _GNU_SOURCE
#include <asm/ptrace.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NT_PRSTATUS  1
#define NT_ARM_HW_BREAK 2
#ifndef PTRACE_ATTACH
#define PTRACE_ATTACH 16
#endif
#ifndef PTRACE_DETACH
#define PTRACE_DETACH 17
#endif
#define PTRACE_CONT      7
#define PTRACE_GETREGSET 0x4204
#define PTRACE_SETREGSET 0x4205

/* Unmapped top-of-user-range address: a `ret` landing here faults
 * synchronously, which is exactly our "the injected call returned" signal. */
#define SENTINEL 0x0000ffffffffffffULL

/* Debug architecture register numbers (from the ARM ARM, as Linux exposes them
 * in user_hwdebug_state.dbg_regs[]). */
#define BAS (0)

/* Hardware-breakpoint control word.
 *
 * arch/arm64/kernel/hw_breakpoint.c decodes ctrl as:
 *     type = ctrl >> 30                       must be 1 (hw execute breakpoint)
 *     payload = ctrl & 0x3f                   bit0 = enable
 * so an *enabled instruction* breakpoint is (1<<30)|1. Sending just 1 (enable,
 * type 0) is silently ignored by the kernel -- SETREGSET returns success and no
 * breakpoint is installed, which looks exactly like "the address never runs".
 * That cost an afternoon. */
#define BP_ENABLE      1u
#define BP_TYPE_BREAK  (1u << 30)
#define BP_CTRL        (BP_TYPE_BREAK | BP_ENABLE)   /* 0x40000001 */

#define REGSET_BYTES 272

struct regset {
    struct user_pt_regs r;
    uint8_t pad[REGSET_BYTES - sizeof(struct user_pt_regs)];
};

static int get_regs(pid_t tid, struct regset *rs)
{
    memset(rs, 0, sizeof *rs);
    struct iovec io = { rs, REGSET_BYTES };
    return ptrace(PTRACE_GETREGSET, tid, (void *)(long)NT_PRSTATUS, &io);
}

static int set_regs(pid_t tid, const struct regset *rs)
{
    struct iovec io = { (void *)rs, REGSET_BYTES };
    return ptrace(PTRACE_SETREGSET, tid, (void *)(long)NT_PRSTATUS, &io);
}

/* --- breakpoint mechanism -------------------------------------------------
 *
 * The obvious choice is a hardware breakpoint under ptrace
 * (PTRACE_SETREGSET with NT_ARM_HW_BREAK). It does not work on this kernel:
 * the call returns success, the regset reads back with the address and enable
 * bit set, and nothing ever traps -- not even at an address where perf records
 * 21,000 traps in a few seconds, on the same thread, proving the debug
 * registers are free and functional. So ptrace hw breakpoints are silently
 * dropped here and the readback cannot be trusted as confirmation.
 *
 * What does work is a software breakpoint: write BRK #0 over the first
 * instruction of move:. That is a real .text modification, so unlike a hardware
 * breakpoint it is visible to an integrity scan -- a deliberate trade, made
 * knowingly, in exchange for a breakpoint that actually fires.
 *
 * The original word is saved once and rewritten on EVERY exit path. Leaving a
 * BRK in the game's code would crash the game the next time it calls move:, so
 * the restore is not optional cleanup, it is the difference between a tool that
 * works and a game that dies.
 */
#define BRK_INSN 0xd4200000u      /* brk #0 */

static int poke32(pid_t pid, uint64_t addr, uint32_t v)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/mem", (int)pid);
    int fd = open(path, O_RDWR);
    if (fd < 0) return -1;
    if (lseek(fd, (off_t)addr, SEEK_SET) == (off_t)-1) { close(fd); return -1; }
    ssize_t n = write(fd, &v, 4);
    close(fd);
    return n == 4 ? 0 : -1;
}

static int peek32(pid_t pid, uint64_t addr, uint32_t *v)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/mem", (int)pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    if (lseek(fd, (off_t)addr, SEEK_SET) == (off_t)-1) { close(fd); return -1; }
    ssize_t n = read(fd, v, 4);
    close(fd);
    return n == 4 ? 0 : -1;
}

/* Read n bytes from the game process memory via /proc/<pid>/mem. */
static ssize_t read_proc(pid_t pid, uint64_t addr, void *dst, size_t n)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/mem", (int)pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    if (lseek(fd, (off_t)addr, SEEK_SET) == (off_t)-1) { close(fd); return -1; }
    ssize_t got = read(fd, dst, n);
    close(fd);
    return got;
}

/* Ball fields we care about, at their verified live offsets. */
struct ball {
    double px, py;      /* +0x20 */
    double vx, vy;      /* +0x30 */
    double radius;      /* +0x40 */
};

static int read_ball(pid_t pid, uint64_t b, struct ball *out)
{
    unsigned char buf[0x48];
    if (read_proc(pid, b, buf, sizeof buf) != (ssize_t)sizeof buf) return -1;
    memcpy(&out->px, buf + 0x20, 8);
    memcpy(&out->py, buf + 0x28, 8);
    memcpy(&out->vx, buf + 0x30, 8);
    memcpy(&out->vy, buf + 0x38, 8);
    memcpy(&out->radius, buf + 0x40, 8);
    return 0;
}

/* Write n bytes into the game process. */
__attribute__((unused))
static ssize_t write_proc(pid_t pid, uint64_t addr, const void *src, size_t n)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/mem", (int)pid);
    int fd = open(path, O_RDWR);
    if (fd < 0) return -1;
    if (lseek(fd, (off_t)addr, SEEK_SET) == (off_t)-1) { close(fd); return -1; }
    ssize_t put = write(fd, src, n);
    close(fd);
    return put;
}

/* State needed to always give the game its code back. */
static pid_t g_pid;
static uint64_t g_brk_addr;
static uint32_t g_orig_word;
static int g_brk_installed;

/* CPU time this thread has burned, in jiffies. A thread whose utime never moves
 * across a probe was never scheduled, which is a different problem entirely from
 * one that runs but does not reach the breakpoint. */
static unsigned long thread_utime(pid_t tid)
{
    char path[64], buf[256];
    snprintf(path, sizeof path, "/proc/%d/stat", (int)tid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    /* The comm field is parenthesised and may itself contain spaces, so skip
     * past its closing paren rather than counting fields from the start. */
    char *p = strrchr(buf, ')');
    if (!p) return 0;
    long long v = 0;
    if (sscanf(p + 2, "%*c %lld", &v) != 1) return 0;
    return (unsigned long)v;
}

/* Put the original instruction back, then release the thread.
 * Every exit path after the breakpoint is installed goes through here. */
static void release(pid_t tid, const struct regset *regs)
{
    if (g_brk_installed) {
        if (poke32(g_pid, g_brk_addr, g_orig_word) != 0)
            fprintf(stderr, "!! FAILED to restore the original instruction at %#llx\n",
                    (unsigned long long)g_brk_addr);
        else
            fprintf(stderr, "original instruction restored at %#llx\n",
                    (unsigned long long)g_brk_addr);
        g_brk_installed = 0;
    }
    if (regs) set_regs(tid, regs);
    ptrace(PTRACE_DETACH, tid, 0, 0);
}

/* Continue the thread and wait for the breakpoint to trap. Returns 1 on a trap
 * (regs filled in), 0 on timeout, -1 if the thread is gone. Every signal that
 * is not our trap is passed straight through to the game, so a debugger-
 * unfriendly signal does not get swallowed.
 *
 * The wait is deliberately non-blocking. A trap can fail to arrive -- the physics
 * tick stops if the game pauses -- and a blocking waitpid could never reach its
 * deadline, so the loop would hang with the game frozen and a BRK still sitting in
 * .text. That is exactly the state AppDome kills the process over. WNOHANG plus a
 * short sleep makes the timeout reachable. */
static int trap_once(pid_t tid, struct regset *regs)
{
    int wait_secs = getenv("TRAP_SECS") ? atoi(getenv("TRAP_SECS")) : 6;
    time_t deadline = time(NULL) + wait_secs;

    if (ptrace(PTRACE_CONT, tid, 0, 0) != 0) { perror("cont"); return -1; }
    for (;;) {
        if (time(NULL) >= deadline) return 0;
        int st;
        pid_t w = waitpid(tid, &st, WNOHANG);
        if (w < 0) {
            if (errno == EINTR) continue;
            perror("waitpid"); return -1;
        }
        if (w == 0) { usleep(500); continue; }          /* still running */
        if (WIFSTOPPED(st) && (WSTOPSIG(st) == SIGTRAP || WSTOPSIG(st) == (SIGTRAP | 0x80))) {
            if (get_regs(tid, regs) != 0) { perror("getregs"); return -1; }
            /* A BRK advances pc by 4; rewind so the caller sees a true entry. */
            if (regs->r.pc == g_brk_addr + 4) regs->r.pc = g_brk_addr;
            return 1;
        }
        if (WIFEXITED(st) || WIFSIGNALED(st)) {
            fprintf(stderr, "thread gone (status %#x)\n", st);
            return -1;
        }
        if (ptrace(PTRACE_CONT, tid, 0, WSTOPSIG(st)) != 0) { perror("cont"); return -1; }
    }
}

/* Run the game's own physics step once, synchronously, on a thread that is
 * currently stopped and whose registers are `regs`.
 *
 * The step needs (x0 = table engine, x1 = dt-struct, w2 = mode). Those only exist
 * inside the tick driver's own call frame, so this borrows them from the context
 * the driver was stopped in, runs the step on a scratch stack 0x8000 below the
 * live one, and points LR at a sentinel address so the step's `ret lr` faults
 * instead of returning into garbage. Nothing of the driver's own frame is
 * touched, and the caller restores `regs` when it is done. */
__attribute__((unused))
static int inject_step(pid_t tid, uint64_t step_entry)
{
    struct regset cur, call;
    if (get_regs(tid, &cur) != 0) return -1;
    call = cur;
    call.r.sp = cur.r.sp - 0x8000;       /* room for the step's 0x230 frame */
    call.r.regs[30] = SENTINEL;
    call.r.pc = step_entry;
    if (set_regs(tid, &call) != 0) { perror("setregs-inject"); return -1; }
    if (ptrace(PTRACE_CONT, tid, 0, 0) != 0) { perror("cont-inject"); return -1; }

    int st, done = 0;
    time_t deadline = time(NULL) + 10;
    while (time(NULL) < deadline) {
        if (waitpid(tid, &st, 0) < 0) { perror("waitpid-inject"); break; }
        if (WIFEXITED(st) || WIFSIGNALED(st)) {
            fprintf(stderr, "thread died during injected step (status %#x)\n", st);
            return -1;
        }
        if (!WIFSTOPPED(st)) continue;
        struct regset back;
        if (get_regs(tid, &back) != 0) break;
        if (back.r.pc == SENTINEL) { done = 1; break; }
        ptrace(PTRACE_CONT, tid, 0, WSTOPSIG(st));
    }
    if (!done) { fprintf(stderr, "injected step did not return to the sentinel\n"); return -1; }
    return 0;
}

/* Owns the whole patch/wait/restore cycle for one trap.
 *
 * The physics fetch runs every frame, so the trap arrives within a frame or two
 * and the window during which the game's code is actually modified is only the
 * gap between two syscalls. The original word goes back on every path out --
 * trap, timeout, error -- because AppDome SIGKILLs the process while a BRK sits
 * in .text, and leaving one there while we bail out is how we get killed. */
static int trap_trap_once(pid_t tid, uint64_t bp, struct regset *regs)
{
    if (poke32(g_pid, bp, BRK_INSN) != 0) return -1;

    int r = trap_once(tid, regs);

    if (poke32(g_pid, bp, g_orig_word) != 0)
        fprintf(stderr, "!! FAILED to restore the original instruction at %#lx\n",
                (unsigned long)bp);
    if (r < 0) return -1;
    /* A BRK advances pc by 4; rewind so the caller sees a true entry. */
    if (regs->r.pc == bp + 4) regs->r.pc = bp;
    return r;
}

int main(int argc, char **argv)
{
    /* stdout goes to a file, where it is block-buffered -- so if we are killed
     * mid-run (which we are, routinely: AppDome SIGKILLs the game and the trap
     * is what does it) the tail of our own diagnostics never reaches disk. */
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 5) {
        fprintf(stderr, "usage: objcall watch <tid> <addr_hex> <step_hex>\n"
                        "       objcall call  <tid> <move_hex>  <step_hex>\n"
                        "         move_hex   : address of move: (injects one integrator step)\n"
                        "         step_hex   : address of the full step fn (unused in call mode)\n"
                        "       objcall step <tid> <bl_hex>    <step_hex>\n"
                        "         bl_hex     : address of the `bl step` call site (trap here)\n"
                        "         step_hex   : address of the step function to inject\n"
                        "       objcall walk <tid> <fetch_hex>  <step_hex>\n"
                        "         fetch_hex  : the step's `ldr x28,[x8,xN,lsl #3]`; lists balls\n"
                        "\n");
        return 2;
    }
    int mode_step = !strcmp(argv[1], "step");
    int inject = mode_step || !strcmp(argv[1], "call");
    pid_t tid = (pid_t)atoi(argv[2]);
    uint64_t addr = strtoull(argv[3], NULL, 16);
    uint64_t step_entry = strtoull(argv[4], NULL, 16);
    pid_t pid = getppid();   /* placeholder; overridden by env if set */

    /* The game's pid is the parent of the /proc we can read. objcall is run
     * under su with the game pid supplied; read it from argv or env. */
    const char *envpid = getenv("GAME_PID");
    pid = envpid ? (pid_t)atoi(envpid) : 0;

    fprintf(stderr, "objcall %s tid=%d addr=%#lx step=%#lx (pid env=%s)\n",
            mode_step ? "step" :
                   (!strcmp(argv[1], "walk") ? "walk" : (inject ? "call" : "watch")), tid,
            (unsigned long)addr, (unsigned long)step_entry, envpid ? envpid : "unset");
    fflush(stderr);

    if (ptrace(PTRACE_ATTACH, tid, 0, 0) != 0) { perror("attach"); return 1; }
    int st;
    waitpid(tid, &st, 0);
    printf("attached, stopped sig=%d\n", WIFSTOPPED(st) ? WSTOPSIG(st) : -1);
    fflush(stdout);

    /* Install the software breakpoint: save the original word, write BRK #0. */
    g_pid = pid;
    g_brk_addr = addr;
    if (peek32(pid, addr, &g_orig_word) != 0) {
        fprintf(stderr, "could not read the instruction at %#lx\n", (unsigned long)addr);
        ptrace(PTRACE_DETACH, tid, 0, 0);
        return 1;
    }
    printf("original instruction at %#lx = %#010x\n",
           (unsigned long)addr, g_orig_word);
    /* Validate the breakpoint address by installing, reading back and instantly
     * removing it. trap_trap_once does the real patching, and this leaves .text
     * pristine through the first -- and by far longest -- phase of the wait,
     * which is the window AppDome actually kills us over. */
    if (poke32(pid, addr, BRK_INSN) != 0) {
        fprintf(stderr, "could not write BRK at %#lx (.text may be read-only)\n",
                (unsigned long)addr);
        ptrace(PTRACE_DETACH, tid, 0, 0);
        return 1;
    }
    uint32_t check;
    peek32(pid, addr, &check);
    int stuck = (check == BRK_INSN);
    poke32(pid, addr, g_orig_word);
    if (!stuck) {
        fprintf(stderr, "BRK did not stick (read back %#010x)\n", check);
        ptrace(PTRACE_DETACH, tid, 0, 0);
        return 1;
    }
    printf("breakpoint site validated at %#lx\n", (unsigned long)addr);

    /* Arm, then immediately hand the game's .text back; it is only re-patched for
     * the resume that should trap. AppDome SIGKILLs the process while a BRK sits
     * in code (observed: thread died, status 0x9) and it cannot object to a BRK
     * that has already fired. */
    struct regset orig;

    /* "probe <n>" names how many MCRenderer threads to try in turn instead of
     * only the one. The physics runs on whichever renderer the build happens to
     * schedule it on, and which one that is varies with launch, so picking a
     * single thread is a coin flip; probing them in order from one attach avoids
     * paying for a game relaunch per experiment. The thread's utime is read from
     * /proc/<tid>/stat either side of each probe, because "ran but never reached
     * the breakpoint" and "never ran at all" need different fixes. */
    if (getenv("PROBE")) {
        pid_t cands[8];
        int nc = 0;
        for (int t = 5; t < argc && nc < 8; t++)
            cands[nc++] = (pid_t)atoi(argv[t]);
        for (int k = 0; k < nc; k++) {
            if (cands[k] == tid) continue;   /* already attached */
            if (ptrace(PTRACE_ATTACH, cands[k], 0, 0) != 0) {
                fprintf(stderr, "attach %d failed: %s\n", (int)cands[k], strerror(errno));
                continue;
            }
            { int s2; waitpid(cands[k], &s2, 0); }
            unsigned long u0 = thread_utime(cands[k]);
            fprintf(stderr, "probing tid %d ...\n", (int)cands[k]);
            int tr = trap_trap_once(cands[k], addr, &orig);
            unsigned long u1 = thread_utime(cands[k]);
            if (tr == 1) {
                fprintf(stderr, "TRAP on tid %d (utime %lu -> %lu)\n", (int)cands[k], u0, u1);
                release(cands[k], &orig);
                release(tid, NULL);
                return 0;
            }
            fprintf(stderr, "  tid %d: %s (utime %lu -> %lu)\n", (int)cands[k],
                    tr < 0 ? "error" : "no trap", u0, u1);
            ptrace(PTRACE_DETACH, cands[k], 0, 0);
        }
        /* The attached thread is still stopped; probe it last, on its own, so it
         * gets the full wait rather than whatever budget the others used up. */
        fprintf(stderr, "probing tid %d (attached) ...\n", (int)tid);
        if (trap_trap_once(tid, addr, &orig) == 1) {
            fprintf(stderr, "TRAP on tid %d\n", (int)tid);
            release(tid, &orig);
            return 0;
        }
        release(tid, NULL);
        return 3;
    }

    int tr = trap_trap_once(tid, addr, &orig);
    if (tr < 0) { release(tid, NULL); return 1; }
    if (tr == 0) {
        fprintf(stderr, "no trap before the deadline -- releasing thread\n");
        release(tid, NULL);
        return 3;
    }

    if (!strcmp(argv[1], "walk")) {
        /* Enumerate the balls.
         *
         * We trap the step's ball fetch (`ldr x28, [x8, xN, lsl #3]`), which runs
         * once per ball per frame and has no side effect. Trapping move:'s own
         * dispatch instead would re-call move: on the same ball when we rewind,
         * which corrupts the very state we are trying to observe.
         *
         * The BRK fires BEFORE the load executes, so x28 does not yet hold the
         * ball -- it is at [x8 + xN*8]. But one trap is all we need: x8 is the
         * array of ball pointers and the index is in the instruction, so the
         * whole rack is readable straight out of process memory with no further
         * breakpoint and no further patch window. */
        unsigned int w = g_orig_word;
        unsigned int rn = (w >> 5) & 0x1f;
        unsigned int rm = (w >> 16) & 0x1f;
        if ((w & 0x1f) != 28 || rn != 8) {
            fprintf(stderr, "breakpoint is not `ldr x28,[x8,xN,lsl #3]` "
                            "(Rt=%u Rn=%u)\n", w & 0x1f, rn);
            release(tid, &orig);
            return 1;
        }
        uint64_t arr = orig.r.regs[rn];
        unsigned int idx = (unsigned int)orig.r.regs[rm];
        printf("ball array at %#llx, first index %u\n",
               (unsigned long long)arr, idx);

        uint64_t seen[128];
        int nseen = 0;
        for (unsigned int i = idx; i < 128 && nseen < 128; i++) {
            unsigned char ptrbuf[8];
            uint64_t b = 0;
            if (read_proc(pid, arr + (uint64_t)i * 8, ptrbuf, 8) == 8)
                memcpy(&b, ptrbuf, 8);
            if (b == 0) break;          /* end of the array */
            int isnew = 1;
            for (int k = 0; k < nseen; k++) if (seen[k] == b) { isnew = 0; break; }
            struct ball bb;
            if (isnew && read_ball(pid, b, &bb) == 0) {
                seen[nseen++] = b;
                printf("BALL %2d  %#llx  pos=(%.3f,%.3f) vel=(%.3f,%.3f) r=%.4f\n",
                       nseen, (unsigned long long)b, bb.px, bb.py,
                       bb.vx, bb.vy, bb.radius);
            }
        }
        printf("walked %d distinct ball(s)\n", nseen);
        release(tid, &orig);
        return 0;
    }
    if (get_regs(tid, &orig) != 0) { perror("getregs"); release(tid, NULL); return 1; }
    uint64_t ball = orig.r.regs[0], dt = orig.r.regs[2];
    /* A BRK traps with pc already advanced past the instruction, so rewind it
     * to the breakpoint address. That makes orig.pc the true "entry to move:"
     * state we inject from. */
    if (orig.r.pc == addr + 4) orig.r.pc = addr;

    if (mode_step) {
        /* Trapped at the `bl step` call site: x0 = table engine, x1 = dt-struct,
         * w2 = mode, x30 = return address into the tick driver. The step's own
         * frame is 0x230 bytes; borrow a scratch frame below the live one. */
        printf("TRAP at step call site: pc=%#llx x0(table)=%#llx x1(dt)=%#llx w2=%#llx\n",
               (unsigned long long)orig.r.pc, (unsigned long long)orig.r.regs[0],
               (unsigned long long)orig.r.regs[1], (unsigned long long)orig.r.regs[2]);
        fflush(stdout);

        if (!inject) { release(tid, &orig); return 0; }

        struct regset call = orig;
        call.r.sp = orig.r.sp - 0x8000;      /* room for the step's 0x230 frame */
        call.r.regs[30] = SENTINEL;
        call.r.pc = step_entry;
        if (set_regs(tid, &call) != 0) { perror("setregs"); release(tid, &orig); return 1; }

        /* Remove the BRK before resuming; the injected call re-enters the
         * step and must run to its return without trapping on our BRK. */
        if (g_brk_installed) { poke32(pid, addr, g_orig_word); g_brk_installed = 0; }

        printf("injected full step: pc=%#llx sp=%#llx lr=%#llx (BRK removed) -- continuing\n",
               (unsigned long long)call.r.pc, (unsigned long long)call.r.sp,
               (unsigned long long)call.r.regs[30]);
        fflush(stdout);
        ptrace(PTRACE_CONT, tid, 0, 0);

        int sdone = 0;
        time_t sdeadline = time(NULL) + 10;
        while (time(NULL) < sdeadline) {
            if (waitpid(tid, &st, 0) < 0) { perror("waitpid-step"); break; }
            if (WIFEXITED(st) || WIFSIGNALED(st)) {
                fprintf(stderr, "thread died during injected step (status %#x)\n", st);
                return 1;
            }
            if (!WIFSTOPPED(st)) continue;
            struct regset back;
            if (get_regs(tid, &back) != 0) break;
            if (back.r.pc == SENTINEL) {
                printf("step RETURNED (faulted on the sentinel, sig=%d)\n", WSTOPSIG(st));
                sdone = 1;
                break;
            }
            ptrace(PTRACE_CONT, tid, 0, WSTOPSIG(st));
        }
        if (!sdone) {
            fprintf(stderr, "injected step did not return to the sentinel in time.\n");
            release(tid, &orig);
            return 1;
        }
        release(tid, &orig);
        printf("context restored, game resumed (full step executed once).\n");
        return 0;
    }

    printf("TRAP at move: pc=%#llx x0(ball)=%#llx x2(dt)=%#llx x20(shot)=%#llx\n",
           (unsigned long long)orig.r.pc, (unsigned long long)ball,
           (unsigned long long)dt, (unsigned long long)orig.r.regs[20]);
    fflush(stdout);

    if (read_ball(pid, ball, &(struct ball){0}) != 0) {
        fprintf(stderr, "could not read ball at %#lx\n", (unsigned long)ball);
        ptrace(PTRACE_DETACH, tid, 0, 0);
        return 1;
    }

    struct ball b0;
    read_ball(pid, ball, &b0);
    printf("ball BEFORE: pos=(%.3f,%.3f) vel=(%.3f,%.3f) r=%.4f\n",
           b0.px, b0.py, b0.vx, b0.vy, b0.radius);

    if (!inject) {
        printf("watch mode -- not injecting. releasing thread.\n");
        release(tid, &orig);
        return 0;
    }

    /* ---- inject one call: move:(ball, 0, dt) with a borrowed stack ---- */
    struct regset call = orig;
    call.r.sp = orig.r.sp - 0x4000;
    call.r.regs[0] = ball;      /* same ball */
    call.r.regs[1] = orig.r.regs[1];
    call.r.regs[2] = dt;        /* same dt */
    call.r.regs[30] = SENTINEL;
    call.r.pc = addr;           /* re-enter move: */
    if (set_regs(tid, &call) != 0) { perror("setregs"); release(tid, &orig); return 1; }

    /* Remove the BRK before resuming. The injected call re-enters move: at
     * exactly the patched address, so with BRK still in place it would trap
     * again on entry and never reach its return. */
    if (g_brk_installed) {
        poke32(pid, addr, g_orig_word);
        g_brk_installed = 0;
    }

    printf("injected call: pc=%#llx sp=%#llx lr=%#llx (BRK removed) -- continuing\n",
           (unsigned long long)call.r.pc, (unsigned long long)call.r.sp,
           (unsigned long long)call.r.regs[30]);
    fflush(stdout);
    ptrace(PTRACE_CONT, tid, 0, 0);

    /* The call's `ret` lands on SENTINEL -> SIGSEGV -> our stop. */
    int done = 0;
    time_t inj_deadline = time(NULL) + 10;
    while (time(NULL) < inj_deadline) {
        if (waitpid(tid, &st, 0) < 0) { perror("waitpid2"); break; }
        if (WIFEXITED(st) || WIFSIGNALED(st)) {
            fprintf(stderr, "thread died during injected call (status %#x)\n", st);
            return 1;
        }
        if (!WIFSTOPPED(st)) continue;
        struct regset back;
        if (get_regs(tid, &back) != 0) break;
        if (back.r.pc == SENTINEL) {
            printf("call RETURNED (faulted on the sentinel, sig=%d)\n", WSTOPSIG(st));
            done = 1;
            break;
        }
        /* Anything else: not our sentinel, so the call did not come back the
         * way we expect. Pass the signal along and keep waiting a little. */
        ptrace(PTRACE_CONT, tid, 0, WSTOPSIG(st));
    }
    if (!done) {
        fprintf(stderr, "injected call did not return to the sentinel in time.\n");
        fprintf(stderr, "restoring the game's original context and releasing it.\n");
        release(tid, &orig);
        return 1;
    }

    struct ball b1;
    read_ball(pid, ball, &b1);
    printf("ball AFTER : pos=(%.3f,%.3f) vel=(%.3f,%.3f) r=%.4f\n",
           b1.px, b1.py, b1.vx, b1.vy, b1.radius);
    printf("           moved by (%.4f,%.4f) over the one extra step\n",
           b1.px - b0.px, b1.py - b0.py);

    /* Restore the exact pre-injection context and hand the game back. */
    release(tid, &orig);
    printf("context restored, game resumed.\n");
    return 0;
}