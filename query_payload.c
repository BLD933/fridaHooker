/* query_payload.c -- ask the engine's OWN getters what a ball holds.
 *
 * WHY THE HOST CANNOT DO THIS.  The getters return their result through the
 * AAPCS64 INDIRECT-RESULT REGISTER, which is x8 for a struct:
 *
 *     spin       ldur q0, [x0, #0x48]  ; ldr d1, [x0, #0x58]
 *                str  q0, [x8]          ; str d1, [x8, #0x10]
 *
 * pt_call sets x0..x7 and NOT x8, so the engine wrote its result to whatever x8
 * happened to be -- 0x8 -- and the process died with a fault at 0x8 on
 * MCRenderer (2026-10-20 23:12).  The setters never touch x8, so they were
 * safe, and the payload could call them.  The GETTERS need x8 pointed at a real
 * buffer, and only code running IN the target can arrange that -- which is this.
 *
 * THE TEST, and it is the whole point.  A raw memory read can echo a write the
 * engine never saw, and a write can be reasserted before the host reads it.  So
 * the payload does three things in one instruction stream:
 *
 *   1. reads the ball's fields DIRECTLY        -> the raw values
 *   2. calls the engine's OWN getters          -> what the engine says
 *   3. compares them
 *
 * If the getter and the raw field agree, the getter is the right one and the
 * offset is the engine's.  If they disagree, the getter reads something else --
 * which is a finding, not a nuisance.
 *
 * AND THE ROUND TRIP: the host writes a distinctive value into the field and
 * then calls this.  If the getter returns the distinctive value, the engine SEES
 * the write.  That is the question the whole project has been unable to answer
 * from the host.
 *
 * NO IMPORTS, so the loader has no relocation to resolve and no GOT slot to get
 * wrong.  An unresolved import is a payload that dies at the first call.
 */

typedef unsigned long u64;

/* ball field offsets, from the engine's own accessors */
#define B_HALFW    0x10
#define B_POS_X    0x20
#define B_POS_Y    0x28
#define B_VEL_X    0x30
#define B_VEL_Y    0x38
#define B_SPIN_X   0x48
#define B_SPIN_Y   0x50
#define B_SPIN_Z   0x58
#define B_MASS     0x60
#define B_STATE    0xA4

/* out[] layout, doubles */
#define O_RAW_HALFW     0
#define O_RAW_POS_X     1
#define O_RAW_POS_Y     2
#define O_RAW_VEL_X     3
#define O_RAW_VEL_Y     4
#define O_RAW_SPIN_X    5
#define O_RAW_SPIN_Y    6
#define O_RAW_SPIN_Z    7
#define O_RAW_STATE     8
#define O_GET_POS_X     9
#define O_GET_POS_Y    10
#define O_GET_VEL_X    11
#define O_GET_VEL_Y    12
#define O_GET_SPIN_X   13
#define O_GET_SPIN_Y   14
#define O_GET_SPIN_Z   15
#define O_IS_MOVING    16
#define O_GET_MASS     17
#define O_COUNT        18

/* ------------------------------------------------------------------ the call */

/* The out-pointer register.  AAPCS64 puts a struct result in x8, and x8 is
 * CALLER-CLOBBERED, so the compiler already assumes a call may destroy it: it
 * keeps nothing live across the call and needs no knowledge of x8.  The
 * implementation is in query_call.S, because the equivalent inline-asm block
 * needs a clobber list naming every register the callee may touch, and that list
 * is longer than the register allocator can satisfy. */
extern void call_getter_x8(void *fn, void *self, void *out);

/* A getter that returns a scalar in x0 -- no indirect result, so an ordinary
 * call.  isMovingOrSpinning is the one that matters: it decides whether the
 * integrator takes the MOVING case, and its disassembly reads +0x30, +0x48 and
 * +0x50 -- the very fields under test. */
extern u64 call_scalar_x0(void *fn, void *self);

/* ------------------------------------------------------------------ the query */

u64 query_ball(u64 ball, u64 outbuf,
                u64 get_position, u64 get_velocity, u64 get_spin,
                u64 get_mass, u64 is_moving_or_spinning)
{
    double *o = (double *)outbuf;

    /* --- 1. the fields, read DIRECTLY ---------------------------------- */
    o[O_RAW_HALFW]  = *(double *)(ball + B_HALFW);
    o[O_RAW_POS_X]  = *(double *)(ball + B_POS_X);
    o[O_RAW_POS_Y]  = *(double *)(ball + B_POS_Y);
    o[O_RAW_VEL_X]  = *(double *)(ball + B_VEL_X);
    o[O_RAW_VEL_Y]  = *(double *)(ball + B_VEL_Y);
    o[O_RAW_SPIN_X] = *(double *)(ball + B_SPIN_X);
    o[O_RAW_SPIN_Y] = *(double *)(ball + B_SPIN_Y);
    o[O_RAW_SPIN_Z] = *(double *)(ball + B_SPIN_Z);
    o[O_RAW_STATE]  = (double)*(int *)(ball + B_STATE);

    /* --- 2. the engine's OWN getters, x8 pointed at a real buffer ------- */
    call_getter_x8((void *)get_position, (void *)ball, (void *)(outbuf + 8 * O_GET_POS_X));
    call_getter_x8((void *)get_velocity, (void *)ball, (void *)(outbuf + 8 * O_GET_VEL_X));
    call_getter_x8((void *)get_spin,     (void *)ball, (void *)(outbuf + 8 * O_GET_SPIN_X));
    call_getter_x8((void *)get_mass,     (void *)ball, (void *)(outbuf + 8 * O_GET_MASS));

    /* --- 3. the predicate that decides the integrator's MOVING case ----- */
    o[O_IS_MOVING] = (double)call_scalar_x0((void *)is_moving_or_spinning,
                                          (void *)ball);

    return O_COUNT;
}
