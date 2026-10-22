/* ctrlscan -- find the object whose +0x4D0 is a shot object, entirely on device.
 *
 * WHY.  The Python version reads the heap one 1 MB chunk at a time through
 * `root()` + `adb pull`, and follows each candidate with another round trip.
 * Measured: 4 MB of a 2.3 GB heap took over two minutes, so a full scan would
 * have run for hours.  Every one of those round trips is a fork+exec on the host
 * and a ~30 ms shell on the device.
 *
 * This does the same search in one process on the device: it reads /proc/PID/mem
 * directly, and for each 8-byte-aligned word that could be a heap pointer it
 * checks *(w+0x4D0).  Only the handful of survivors are printed, so the caller
 * pays one round trip for the whole scan instead of one per megabyte.
 *
 * WHAT IT DECIDES, AND WHAT IT DELIBERATELY DOES NOT.  It tests the SHAPE:
 * *(w+0x4D0) is a readable pointer whose first word (the class) is also a
 * readable pointer.  It does NOT decide whether that class implements
 * `setAimAngle:` -- that needs the class's method tables, which the Python side
 * already knows how to walk, and which costs one read per candidate.  So this
 * prints a shortlist and the Python side confirms each one.  A shape filter that
 * printed nothing would be indistinguishable from "no controller"; the count of
 * survivors is printed for exactly that reason.
 *
 * usage:
 *   ctrlscan <pid> <out.txt> <max_mb> [min_addr_hex]
 *
 * out.txt lines:  CTRL <controller> <shot> <shot_class> <controller_class>
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SHOT_FIELD 0x4D0ULL

static pid_t g_pid;
static int g_fd = -1;

static int ensure_fd(void)
{
    if (g_fd >= 0) return g_fd;
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/mem", (int)g_pid);
    g_fd = open(path, O_RDONLY);
    return g_fd;
}

static ssize_t rd(uint64_t addr, void *dst, size_t n)
{
    if (ensure_fd() < 0) return -1;
    if (lseek(g_fd, (off_t)addr, SEEK_SET) == (off_t)-1) return -1;
    ssize_t got = read(g_fd, dst, n);
    return got;
}

static int word(uint64_t addr, uint64_t *out)
{
    return rd(addr, out, 8) == 8;
}

/* A live heap pointer on this device: user-space, non-zero, in the low 48 bits.
 * Anything else cannot be a malloc'd object and is rejected before a read. */
static int plausible(uint64_t w)
{
    return w >= 0x100000000ULL && (w >> 48) == 0;
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: %s <pid> <out.txt> <max_mb> [min_addr_hex]\n", argv[0]);
        return 2;
    }
    g_pid = (pid_t)strtol(argv[1], NULL, 10);
    const char *outpath = argv[2];
    double max_mb = atof(argv[3]);
    uint64_t min_addr = argc > 4 ? strtoull(argv[4], NULL, 16) : 0;

    FILE *out = fopen(outpath, "w");
    if (!out) { perror("fopen out"); return 1; }

    /* Walk the process's own maps for writable, non-file regions -- the heap. */
    char maps[64];
    snprintf(maps, sizeof maps, "/proc/%d/maps", (int)g_pid);
    FILE *m = fopen(maps, "r");
    if (!m) { perror("fopen maps"); return 1; }

    uint64_t budget = (uint64_t)(max_mb * 1024.0 * 1024.0);
    uint64_t scanned = 0;
    uint64_t candidates = 0;
    uint64_t hits = 0;
    static unsigned char buf[1 << 20];

    char line[512];
    while (fgets(line, sizeof line, m) && scanned < budget) {
        unsigned long lo, hi;
        char perms[8];
        if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) != 3) continue;
        if (perms[0] != 'r' || perms[1] != 'w') continue;
        /* Skip file-backed mappings: a .so's writable data is not the heap, and
         * the controller is a malloc'd object. */
        if (strstr(line, " /") && !strstr(line, "(deleted)\n")) continue;
        if ((uint64_t)lo < min_addr) continue;

        uint64_t off = lo;
        while (off < hi && scanned < budget) {
            size_t want = (size_t)((hi - off) > sizeof buf ? sizeof buf : (hi - off));
            ssize_t got = rd(off, buf, want);
            if (got <= 0) { off += want; continue; }
            scanned += (uint64_t)got;
            size_t n = (size_t)got / 8 * 8;
            for (size_t i = 0; i < n; i += 8) {
                uint64_t w;
                memcpy(&w, buf + i, 8);
                if (!plausible(w)) continue;
                candidates++;
                uint64_t shot;
                if (!word(w + SHOT_FIELD, &shot) || !plausible(shot)) continue;
                uint64_t shot_cls;
                if (!word(shot, &shot_cls) || !plausible(shot_cls)) continue;
                uint64_t ctrl_cls;
                if (!word(w, &ctrl_cls) || !plausible(ctrl_cls)) continue;
                fprintf(out, "CTRL %llx %llx %llx %llx\n",
                        (unsigned long long)w, (unsigned long long)shot,
                        (unsigned long long)shot_cls,
                        (unsigned long long)ctrl_cls);
                fflush(out);
                hits++;
            }
            off += want;
        }
    }
    fclose(m);
    fclose(out);
    printf("scanned %.1f MB  candidates %llu  shape hits %llu\n",
           scanned / 1048576.0, (unsigned long long)candidates,
           (unsigned long long)hits);
    return 0;
}
