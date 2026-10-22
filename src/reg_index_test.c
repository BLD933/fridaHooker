/* Does the write_reg register index survive a value that does not fit?
 *
 * The bug this pins: `int reg = (int)k_parse_num(p);` narrowed BEFORE the range
 * check, so `write_reg <addr> 4294967296 <val>` -- 2^32 -- truncated to reg 0 and
 * wrote x0. That is the register a caller writing reg=4 was specifically trying not
 * to touch, and the module answered OK.
 *
 * Same parser the module uses, so this is the real arithmetic and not a model of it.
 */
#include <stdio.h>
#include <stdint.h>

/* kfrida.c k_parse_num, verbatim. */
static long k_strtol(const char *s);
static uint64_t k_strtoull_hex(const char *s);

static long k_parse_num(const char *s)
{
    if (!s) return 0;
    while (*s == ' ') s++;
    int neg = 0;
    if (*s == '-') { neg = 1; s++; }
    else if (*s == '+') { s++; }
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        uint64_t v = k_strtoull_hex(s);
        return neg ? -(long)v : (long)v;
    }
    long v = 0;
    int ndig = 0;
    while (*s >= '0' && *s <= '9' && ndig < 18) {
        v = v * 10 + (*s - '0');
        s++;
        ndig++;
    }
    return neg ? -v : v;
}

static long k_strtol(const char *s) { (void)s; return 0; }
static uint64_t k_strtoull_hex(const char *s)
{
    uint64_t val = 0;
    while (*s == ' ') s++;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    for (;;) {
        char c = *s++;
        if (c >= '0' && c <= '9') val = (val << 4) | (c - '0');
        else if (c >= 'a' && c <= 'f') val = (val << 4) | (c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') val = (val << 4) | (c - 'A' + 10);
        else break;
    }
    return val;
}

/* The fixed form: narrow only after the range check. */
static int accept_reg(const char *p, int *out)
{
    long regl = k_parse_num(p);
    if (regl < 0 || regl > 3) return 0;
    *out = (int)regl;
    return 1;
}

/* The old form, for comparison. */
static int old_accept_reg(const char *p, int *out)
{
    int reg = (int)k_parse_num(p);
    if (reg < 0 || reg > 3) return 0;
    *out = reg;
    return 1;
}

static int fails = 0;

static void check(const char *label, int ok)
{
    printf("  %s  %s\n", ok ? "ok  " : "FAIL", label);
    if (!ok) fails++;
}

int main(void)
{
    int reg;

    check("reg=0 accepted", accept_reg("0", &reg) && reg == 0);
    check("reg=3 accepted", accept_reg("3", &reg) && reg == 3);
    check("reg=4 refused", !accept_reg("4", &reg));
    check("reg=-1 refused", !accept_reg("-1", &reg));

    /* The truncation case. 2^32 fits a long, so k_parse_num returns it intact; the
     * old code narrowed it to int on the way to the check. */
    check("2^32 refused (2^32 mod 2^32 == 0 would alias onto x0)",
          !accept_reg("4294967296", &reg));
    check("2^32+1 refused (would alias onto x1)",
          !accept_reg("4294967297", &reg));
    check("2^32+3 refused (would alias onto x3)",
          !accept_reg("4294967299", &reg));

    /* Demonstrate the old behaviour so the test is not just asserting the fix. */
    if (old_accept_reg("4294967296", &reg)) {
        printf("  note  the OLD narrowing accepted 4294967296 as reg %d\n", reg);
        check("old code aliased it onto a valid register", reg == 0);
    } else {
        printf("  note  old code also refused it on this platform\n");
    }

    printf("\n%s\n", fails ? "FAILURES" : "all pass");
    return fails ? 1 : 0;
}
