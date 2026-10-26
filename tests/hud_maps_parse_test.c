/* Feed a saved /proc/<pid>/maps through the payload's parser. */
#define HUD_HOST_TEST
#include "../src/hud/hud.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static unsigned char img[4 << 20];

void hud_log(const char *fmt, ...) { (void)fmt; }
void hud_log_init(void) {}

int hud_read(uintptr_t addr, void *dst, size_t len)
{
    (void)addr; (void)dst; (void)len;
    return -1;
}

int main(int argc, char **argv)
{
    int fd;
    ssize_t n;
    HudMapPub m;
    int ex = 0, eng = 0;

    if (argc < 2) { fprintf(stderr, "usage: %s maps.txt\n", argv[0]); return 2; }
    fd = open(argv[1], O_RDONLY);
    if (fd < 0) { perror("open"); return 2; }
    n = read(fd, img, sizeof(img) - 1);
    close(fd);
    if (n <= 0) return 2;

    printf("parsed=%d\n", hud_maps_parse((char *)img, (size_t)n));
    for (int i = 0; hud_maps_iter(i, &m) == 0; i++) {
        if (m.prot & 4) ex++;
        if (m.path && strstr(m.path, "eightballpool")) {
            eng++;
            if (eng <= 8)
                printf("  prot=%d %#lx-%#lx off=%#lx %s\n",
                       m.prot, (unsigned long)m.start, (unsigned long)m.end,
                       (unsigned long)m.off, m.path);
        }
    }
    printf("exec=%d engine_paths=%d\n", ex, eng);
    return 0;
}
