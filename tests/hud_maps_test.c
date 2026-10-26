/* Offline check of the in-memory ELF walk against a real .so on the host. */
#define HUD_HOST_TEST
#include "../src/hud/hud.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned char *g_img;
static size_t g_sz;
static uintptr_t g_base;

int hud_read(uintptr_t addr, void *dst, size_t len)
{
    if (addr < g_base || addr + len > g_base + g_sz || addr + len < addr) return -1;
    memcpy(dst, (void *)addr, len);
    return 0;
}

int main(int argc, char **argv)
{
    int fd;
    struct stat st;
    uintptr_t out = 0;
    const char *names[] = { "eglSwapBuffers", "eglSwapBuffersWithDamageKHR", NULL };

    if (argc < 2) { fprintf(stderr, "usage: %s file.so\n", argv[0]); return 2; }
    fd = open(argv[1], O_RDONLY);
    if (fd < 0 || fstat(fd, &st) != 0) { perror("open"); return 2; }
    g_sz = (size_t)st.st_size;
    g_img = mmap(NULL, g_sz, PROT_READ, MAP_PRIVATE, fd, 0);
    if (g_img == MAP_FAILED) { perror("mmap"); return 2; }
    g_base = (uintptr_t)g_img;

    for (int i = 0; names[i]; i++) {
        out = 0;
        if (hud_elf_sym(g_base, names[i], &out) == 0)
            printf("%-32s -> %#lx (offset %#lx)\n", names[i], out, out - g_base);
        else
            printf("%-32s -> not found\n", names[i]);
    }
    return 0;
}
