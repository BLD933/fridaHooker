/* R5-pure: NOTHING but GPR adds in the armed page after startup.
 * Aliveness checked via pidof (no prints/calls/adrp in loop). */
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    printf("R5B pid=%d main=%p\n", getpid(), (void *)main);
    fflush(stdout);
    sleep(3); /* arm window: startup adrp done, loop not yet entered */
    __asm__ volatile(
        "mov x19, #1\n"
        "1:\n"
        "add x19, x19, #1\n"
        "add x20, x19, x19\n"
        "add x21, x20, x19\n"
        "cbnz x19, 1b\n"
        :
        :
        : "x19", "x20", "x21", "memory");
    return 0;
}
