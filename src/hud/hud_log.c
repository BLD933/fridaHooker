/* hud_log.c -- one-line logging into the app's own data dir.
 *
 * /data/local/tmp is not writable by the app's uid, and logcat needs a liblog
 * import, so the log lives next to the app: /data/data/<pkg>/hud.log.
 */
#define _GNU_SOURCE
#include "hud.h"

#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* The log is append-only and a long session writes a line every few seconds,
 * so without a cap it grows until the phone runs out of space (a 5 s status
 * tick alone is ~35k lines a day).  Past 4 MB the file is started over: it is
 * a diagnostic, and the recent lines are the ones worth keeping. */
#define LOG_MAX_BYTES (4 * 1024 * 1024)

static int  g_fd = -1;
static char g_dir[160];
static char g_log[192];
static char g_off[192];

static void build_paths(void)
{
    char cmd[128];
    int n = 0;
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        n = (int)read(fd, cmd, sizeof(cmd) - 1);
        close(fd);
    }
    if (n <= 0) {
        cmd[0] = 0;
        n = 0;
    }
    cmd[n] = 0;
    /* the process name is the package; drop any :suffix */
    for (int i = 0; i < n; i++) {
        if (cmd[i] == ':') { cmd[i] = 0; break; }
    }
    if (!cmd[0]) {
        snprintf(g_dir, sizeof(g_dir), "/data/local/tmp");
    } else {
        snprintf(g_dir, sizeof(g_dir), "/data/data/%s", cmd);
    }
    snprintf(g_log, sizeof(g_log), "%s/hud.log", g_dir);
    /* The kill-switch and mode files must be writable by root/shell (which the
     * app's own data dir is not) yet readable by the app. /data/local/tmp is
     * root-writable and world-readable, so the app can poll it every second. */
    snprintf(g_off, sizeof(g_off), "/data/local/tmp/hud.off");
}

const char *hud_data_dir(void)
{
    if (!g_dir[0]) build_paths();
    return g_dir;
}

void hud_log_init(void)
{
    if (g_fd >= 0) return;
    if (!g_dir[0]) build_paths();
    g_fd = open(g_log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (g_fd >= 0) {
        struct stat st;
        if (fstat(g_fd, &st) == 0 && st.st_size > LOG_MAX_BYTES) {
            close(g_fd);
            g_fd = open(g_log, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        }
    }
    if (g_fd < 0) {
        /* last resort: the world-readable tmp dir (works when the app is
         * running as root or the dir is group-writable) */
        snprintf(g_log, sizeof(g_log), "/data/local/tmp/hud.log");
        g_fd = open(g_log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    }
}

void hud_log(const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    int n;

    if (g_fd < 0) hud_log_init();
    if (g_fd < 0) return;

    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > (int)sizeof(buf) - 2) n = (int)sizeof(buf) - 2;
    buf[n++] = '\n';

    /* a single write keeps lines from interleaving across threads */
    (void)write(g_fd, buf, (size_t)n);
}

int hud_kill_switch(void)
{
    if (!g_off[0]) build_paths();
    return access(g_off, F_OK) == 0;
}
