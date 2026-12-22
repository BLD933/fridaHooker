/* hud_main.c -- constructor, boot, exports.
 *
 * The constructor and hud_boot both run on a thread stopped by ptrace, so
 * neither may allocate or create threads: the discovery thread is started from
 * the first eglSwapBuffers call, on the game's own render thread.
 */
#define _GNU_SOURCE
#include "hud.h"

#include <string.h>
#include <unistd.h>

static HudCfg g_cfg;
static int    g_booted;

__attribute__((constructor))
static void hud_init(void)
{
    /* Keep this to the minimum: it runs on a thread the host stopped with
     * ptrace. Everything that can block or allocate happens in hud_boot. */
    hud_log_init();
    hud_log("hud: constructor pid=%d", (int)getpid());
}

__attribute__((visibility("default")))
int hud_boot(HudCfg *cfg)
{
    memset(&g_cfg, 0, sizeof(g_cfg));
    if (cfg && cfg->magic == HUD_CFG_MAGIC) {
        /* Append-only config: a v1 host simply does not send the new tail. */
        size_t n = sizeof(g_cfg);
        if (cfg->version < HUD_CFG_VERSION) n = offsetof(HudCfg, step);
        memcpy(&g_cfg, cfg, n);
    } else {
        hud_log("hud: boot with a bad config (magic=%x)", cfg ? cfg->magic : 0);
    }
    g_cfg.magic = HUD_CFG_MAGIC;
    if (g_cfg.k_base < 100.0 || g_cfg.k_base > 5000.0) g_cfg.k_base = 666.0;
    if (!(g_cfg.affine[1] > 0.1)) {
        g_cfg.affine[0] = 799.808;
        g_cfg.affine[1] = 3.86762;
        g_cfg.affine[2] = 413.066;
        g_cfg.affine[3] = 3.90276;
    }
    hud_log("hud: boot base=%p gm=%p array=%p k=%.1f build=%s %s",
            (void *)(uintptr_t)g_cfg.engine_base, (void *)(uintptr_t)g_cfg.gm,
            (void *)(uintptr_t)g_cfg.array, g_cfg.k_base, __DATE__, __TIME__);
    hud_gl_set_affine(g_cfg.affine);
    hud_hook_set_engine_fallback((g_cfg.flags & 1u) != 0);
    hud_hook_set_selftest((g_cfg.flags & 2u) != 0);
    hud_gl_set_marker((g_cfg.flags & 2u) != 0);
    hud_sim_set_step((uintptr_t)g_cfg.step);
    hud_mode_set(g_cfg.mode ? (int)g_cfg.mode : HUD_MODE_SOLVER);
    {
        /* Log the mode that is actually in force: a host that sends mode=0
         * gets the solver default, and the old line printed nothing at all. */
        int m = hud_mode();
        hud_log("hud: mode=%s%s%s step=%p", (m & HUD_MODE_SOLVER) ? "solver " : "",
                (m & HUD_MODE_PATH) ? "path " : "",
                (m & HUD_MODE_VERDICT) ? "verdict" : "",
                (void *)(uintptr_t)g_cfg.step);
    }
    if (g_cfg.flags & 4u) hud_sim_probe();
    hud_maps_refresh();
    g_booted = 1;                /* the scan thread installs the hook: a full
                                  * heap scan must never run on this thread */
    hud_hook_set_enabled(1);
    /* dlopen already ran on this thread, so pthread_create is safe here too;
     * the thread also retries the hook, which matters when the host injects
     * before the game has created a GL context. */
    hud_scan_start(&g_cfg);
    return 0;
}

/* Called on every swap: a no-op once the discovery thread exists, and the
 * retry path when pthread_create failed at boot. */
void hud_scan_kick(void)
{
    if (g_booted) hud_scan_start(&g_cfg);
}

__attribute__((visibility("default")))
void hud_off(void)
{
    hud_hook_set_enabled(0);
    hud_scan_stop();
    hud_log("hud: off");
}

__attribute__((visibility("default")))
int hud_status(void)
{
    return (g_booted ? 1 : 0) | (hud_hook_tier() << 8) | (hud_hook_slots() << 16);
}
