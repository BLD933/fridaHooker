/* spin_payload.c -- read a ball, drive it through the engine's OWN setters, and
 * read it back, ALL INSIDE THE TARGET, in one call.
 *
 * WHY THIS EXISTS.  The engine REASSERTS a ball's fields.  A write to +0x30 and
 * +0xA4 from the host, followed by a read from the host, loses the race every
 * time: the adb round trip is ~1.8 s, and by then the engine has put the ball
 * back to rest.  The measured result was "state=1, v=(0,0)" -- a measurement of
 * the reassertion, not of the write.
 *
 * So the read has to happen in the same instant as the write, and the only place
 * that is true is inside the target.  This payload is that: it is loaded into the
 * game with Call.load_so, and ONE call does
 *
 *     read the ball's fields      -> out[0..7]
 *     call the engine's setVelocity:  (ball, 0, &vec[0])
 *     call the engine's setSpin:      (ball, 0, &vec[2])
 *     call the engine's setState:     (ball, 0, 2)
 *     read the ball's fields again -> out[8..13]
 *
 * The AFTER values are read in the same instruction stream, immediately after the
 * setters returned, so no reassert can slip in between.
 *
 * THE ARGUMENT CONVENTION is the engine's, not AAPCS's:
 *
 *     x0 = self (the ball)
 *     x1 = the selector -- unused by these three, they read the value from x2
 *     x2 = the argument: an int for setState:, a POINTER to the doubles for the
 *          two vector setters
 *
 * The GETTERS are deliberately NOT called here.  They return their result through
 * the AAPCS64 indirect-result register (x8 for a struct), and pt_call does not set
 * x8 -- so calling a getter wrote the result to 0x8 and killed the game with a
 * fault at 0x8 on MCRenderer (2026-10-20 23:12).  The setters never touch x8, so
 * they are safe; this payload reads the fields directly instead of asking.
 *
 * NO EXTERNAL CALLS.  The payload imports nothing, so the loader has no
 * relocation to resolve and no GOT slot to get wrong.  That is deliberate: a
 * payload with an unresolved import is a payload that dies at the first call.
 */

typedef unsigned long u64;

/* ball field offsets, from the engine's own accessors */
#define B_VEL_X   0x30
#define B_VEL_Y   0x38
#define B_SPIN_X  0x48
#define B_SPIN_Y  0x50
#define B_SPIN_Z  0x58
#define B_POS_X   0x20
#define B_POS_Y   0x28
#define B_STATE   0xA4

/* out[] layout, doubles */
#define O_BEFORE_VX   0
#define O_BEFORE_VY   1
#define O_BEFORE_SX   2
#define O_BEFORE_SY   3
#define O_BEFORE_SZ   4
#define O_BEFORE_ST   5
#define O_BEFORE_PX   6
#define O_BEFORE_PY   7
#define O_AFTER_VX    8
#define O_AFTER_VY    9
#define O_AFTER_SX   10
#define O_AFTER_SY   11
#define O_AFTER_SZ   12
#define O_AFTER_ST   13
#define O_COUNT       14

/* vec[] layout, doubles: the velocity pair first, then the spin triple */
#define V_VX     0
#define V_VY     1
#define V_SPIN_X 2
#define V_SPIN_Y 3
#define V_SPIN_Z 4

u64 spin_payload(u64 ball, u64 vecbuf, u64 outbuf,
                 u64 set_velocity, u64 set_spin, u64 set_state, u64 want_state)
{

    double *o = (double *)outbuf;

    /* --- BEFORE -------------------------------------------------------- */
    o[O_BEFORE_VX] = *(double *)(ball + B_VEL_X);
    o[O_BEFORE_VY] = *(double *)(ball + B_VEL_Y);
    o[O_BEFORE_SX] = *(double *)(ball + B_SPIN_X);
    o[O_BEFORE_SY] = *(double *)(ball + B_SPIN_Y);
    o[O_BEFORE_SZ] = *(double *)(ball + B_SPIN_Z);
    o[O_BEFORE_ST] = (double)*(int *)(ball + B_STATE);
    o[O_BEFORE_PX] = *(double *)(ball + B_POS_X);
    o[O_BEFORE_PY] = *(double *)(ball + B_POS_Y);

    /* --- the engine's own setters -------------------------------------- */
    /* THE ORDER.  setState: notifies the sprite (ball+0x18) when the state
     * changes, and the shot may READ the velocity at that moment.  So the
     * state goes FIRST, then the velocity and the spin -- the other order
     * writes the velocity before anything is looking for it. */
    ((void (*)(u64, u64, u64))set_state)(ball, 0, want_state);
    ((void (*)(u64, u64, u64))set_velocity)(ball, 0, vecbuf);
    ((void (*)(u64, u64, u64))set_spin)(ball, 0, vecbuf + 8 * V_SPIN_X);

    /* --- AFTER, in the same instant ------------------------------------ */
    o[O_AFTER_VX] = *(double *)(ball + B_VEL_X);
    o[O_AFTER_VY] = *(double *)(ball + B_VEL_Y);
    o[O_AFTER_SX] = *(double *)(ball + B_SPIN_X);
    o[O_AFTER_SY] = *(double *)(ball + B_SPIN_Y);
    o[O_AFTER_SZ] = *(double *)(ball + B_SPIN_Z);
    o[O_AFTER_ST] = (double)*(int *)(ball + B_STATE);

    return O_COUNT;
}
