/* query_call.S -- call a function whose result comes back through x8.
 *
 * AAPCS64 puts a struct result in the INDIRECT-RESULT REGISTER, which is x8.  The
 * engine's getters do exactly that:
 *
 *     spin       ldur q0, [x0, #0x48]  ; ldr d1, [x0, #0x58]
 *                str  q0, [x8]          ; str d1, [x8, #0x10]
 *
 * pt_call sets x0..x7 and NOT x8, so calling a getter from the host wrote the
 * result to whatever x8 happened to be -- 0x8 -- and the process died with a fault
 * at 0x8 on MCRenderer.
 *
 * WHY A SEPARATE ASSEMBLY FILE.  In C, the same thing is an inline-asm block with a
 * clobber list naming every register the callee may touch -- and that list is
 * longer than the register allocator can satisfy, so it does not compile.  Here it
 * is not needed at all: x8 is CALLER-CLOBBERED in AAPCS64, so the compiler already
 * assumes a call may destroy it and will not keep anything live across the call.
 * The compiler needs no knowledge of x8 at all -- it just calls an ordinary
 * function.
 *
 *     x0 = the function
 *     x1 = self
 *     x2 = the out buffer
 *
 * THE REGISTER SHUFFLE, which the first version got wrong.  The engine's getter is
 * an ObjC method (self, _cmd, out), and its disassembly reads only x0 (self) and
 * x8 (the out buffer) -- x1, the selector, is not read.  So the callee must see
 *
 *     x0 = self
 *     x8 = the out buffer
 *
 * and the FIRST version of this file called `blr x0` with x0 still holding the
 * FUNCTION POINTER.  The getter then read the ball struct out of the function's own
 * address and the call never returned -- "did not reach the gadget in 6017 polls".
 * The fix is to move the function pointer out of x0 first.
 *
 * THE SYMBOL IS HIDDEN.  A .global symbol in a shared object is PREEMPTIBLE: the
 * linker binds it through the GOT, so the loader sees an unresolved import for it
 * and refuses ("unresolved import(s): call_getter_x8").  The loader was right --
 * an unrelocated GOT slot points at the dynamic resolver.  `.hidden` makes the
 * linker bind it locally, and then there is no relocation to resolve at all.
 */
.text
.global call_getter_x8
.hidden call_getter_x8
.type call_getter_x8, %function
call_getter_x8:
        mov     x8, x2          /* the out buffer */
        mov     x2, x0          /* the function pointer, out of x0 */
        mov     x0, x1          /* self */
        blr     x2
        ret
.size call_getter_x8, .-call_getter_x8

/* A getter that returns a scalar in x0 -- no indirect result.
 *
 *     x0 = the function
 *     x1 = self
 */
.text
.global call_scalar_x0
.hidden call_scalar_x0
.type call_scalar_x0, %function
call_scalar_x0:
        mov     x2, x0          /* the function pointer, out of x0 */
        mov     x0, x1          /* self */
        blr     x2
        ret
.size call_scalar_x0, .-call_scalar_x0
