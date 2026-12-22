/* hud.h -- in-process GLES2 aim overlay for 8 Ball Pool.
 *
 * Loaded into the game by hooker.call.Call.load_so (no dlopen, no linker map
 * entry). The constructor only installs the swap hook; hud_boot() starts the
 * discovery thread and hands it the addresses the host already knows.
 */
#ifndef HUD_H
#define HUD_H

#include <stdint.h>
#include <stddef.h>

/* ---- game layout (engine-base relative) ---------------------------------- */
/* Build 56.34.0 / versionCode 4064, measured live 2026-11-07 on pid 18128 and
 * re-confirmed on pid 358.  The previous values are kept in the comment because
 * the deltas are the useful part: GM_CLASS moved -2.9 MB while TABLE_CLASS
 * moved +1.1 MB, i.e. these are vtable addresses in a data segment that is
 * re-laid-out per build, in no fixed relationship to each other. They are NOT
 * safe to derive from one another; each must be re-measured or resolved at
 * runtime from a live object's vptr. */
#define HUD_GM_CLASS_OFF     0x4463200u   /* was 0x47375C0 */
#define HUD_TABLE_CLASS_OFF  0x4dccfa0u   /* was 0x4CC5AF8 */
#define HUD_CUE_CLASS_OFF    0x4E66670u   /* unchanged on 4064 (7/8 code slots) */
#define HUD_K_BASE_OFF       0x4389170u   /* eng+ -> ptr -> double (NOT re-verified) */
#define HUD_K_SPIN_OFF       0x43895B0u   /* eng+ -> ptr -> double (NOT re-verified) */

/* physics_step + 0x17C: ldr x26, [x8, x27, lsl #3], x8 = the rack array.
 * The absolute address moves every build (4064: 0x3b5fb98), but the offset
 * inside the step held across the 4035->4064 update and the fetch is found by
 * disassembly anyway (predict_shot.find_step_and_fetch). docs/SIM-FUNCTION.md. */
#define HUD_FETCH_OFF        0x3b5fb98u

#define HUD_GM_TABLE         0x408        /* was 0x400; +0x400 now holds another obj */
#define HUD_GM_SHOT          0x4D0
#define HUD_GM_ENGLISH       0x4E0
/* Measured live (game/shot_state.py): the shot object holds the aim through a
 * separate holder, and the holder points back at the Table. The old 0x20/0x38
 * pair was never the aim, which is why have_aim stayed 0. */
#define HUD_SHOT_HOLDER      0x3B8
#define HUD_SHOT_POWER_RAW   0x3C0
#define HUD_HOLDER_AIM       0x28    /* radians, CCW, +y up */
#define HUD_HOLDER_BACKREF   0x00    /* -> the Table */
#define HUD_ENGLISH_VAL      0x3C8   /* two doubles, each -1..1 */

#define HUD_BALL_SIZE        0x180
#define HUD_BALL_HALFWIDTH   0x10    /* 136.0: a slot that is not a ball fails this */
#define HUD_BALL_INSTANCE    0x18
#define HUD_BALL_POS         0x20
#define HUD_BALL_VEL         0x30
#define HUD_BALL_SPIN        0x48
/* Everything from the group field down shifted +8 on build 4064. The three
 * fields are now contiguous int32s at +0xA8/+0xAC/+0xB0 and were verified by
 * reading a live 16-ball rack: ids came back 0..15 in slot order, and the
 * group values were 0 (cue), 1 (solids), 2 (stripes), 4 (the eight). */
#define HUD_BALL_GROUP       0xA8    /* was 0xA0: 0 cue, 1 solids, 2 stripes, 4 eight */
#define HUD_BALL_STATE       0xAC    /* was 0xA4 */
#define HUD_BALL_ID          0xB0    /* was 0xA8 */

/* ---- table constants (game/aim_solver.py) -------------------------------- */
#define HUD_HL        127.0
#define HUD_HW        63.5
#define HUD_R_BALL    3.80048
#define HUD_R2        (2.0 * HUD_R_BALL)
#define HUD_DRAG      40.35

/* ---- config handed over by the host -------------------------------------- */
#define HUD_CFG_MAGIC 0x48554443u   /* "HUDC" */
#define HUD_CFG_VERSION 2u

/* What the overlay draws. Independent bits, so any combination works. */
#define HUD_MODE_SOLVER   1u   /* geometric ghost line (the old behaviour) */
#define HUD_MODE_PATH     2u   /* engine trajectory for the player's own aim */
#define HUD_MODE_VERDICT  4u   /* engine verdict on the solver's candidates */
#define HUD_MODE_ENGINE   (HUD_MODE_PATH | HUD_MODE_VERDICT)

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t engine_base;
    uint64_t gm;
    uint64_t array;
    double   k_base;
    double   affine[4];   /* off_x, scale_x, off_y, scale_y (1600x720 basis) */
    uint32_t flags;
    uint32_t group;   /* 0 = auto, 1 = solids, 2 = stripes, 3 = every ball */
    /* v2 -- append-only: a v1 host leaves these zero and still boots. */
    uint64_t step;    /* ABSOLUTE step(table, ctx, int); 0 = scan for it */
    uint32_t mode;    /* HUD_MODE_* initial value */
    uint32_t pad;
} HudCfg;

/* ---- shared state --------------------------------------------------------- */
typedef struct {
    double  x, y;
    double  vx, vy;
    int32_t state;
    int32_t id;
} HBall;

typedef struct {
    HBall   b[16];
    int     n;
    double  aim_rad;
    double  power_raw;
    double  ex, ey;
    double  k_base;
    double  k_spin;      /* live spin multiplier; 0 => write no spin */
    uint64_t gm, table, array;
    uint64_t rack;       /* digest of the 16 (id, state, x, y) this iteration */
    int     have_gm;
    int     have_array;
    int     have_aim;    /* aim_rad came from a live holder, not a default */
    int     my_group;    /* 0 = all/open, 1 = solids 1-7, 2 = stripes 9-15 */
    int     cue_ok;
} HudSnap;

/* ---- engine trajectory ---------------------------------------------------- */
/* The child records one [x,y] per ball per tick in a 268 KB shared ring. That
 * ring is read once, on the discovery thread, and decimated into this: the
 * render thread must never touch 268 KB per frame. */
#define HUD_TRACE_MAXB 16    /* one slot per ball: a path for every ball the shot moves */
#define HUD_TRACE_MAXP 256   /* decimated points per ball (256 = one per tick for ~300-tick shots) */

typedef struct {
    int32_t id;
    int32_t n;
    float   xy[HUD_TRACE_MAXP * 2];   /* table units; hud_gl maps them */
} HPath;

typedef struct {
    uint64_t key;          /* the sim this came from; 0 = nothing published */
    uint64_t rack;         /* digest of the clones that produced it */
    int32_t  kind;         /* 0 = path preview, 1 = verdict */
    int32_t  verdict;      /* -1 unknown, 0 miss, 1 target potted, 2 other pot, 3 scratch */
    int32_t  target;       /* ball id the verdict was about */
    int32_t  pocket;
    int32_t  scratch;
    int32_t  ticks;
    int32_t  npaths;
    int32_t  potted_mask;  /* bit per ball id */
    int32_t  clone_ms;
    int32_t  wait_ms;
    int32_t  predictive;   /* 1 = simulated at an assumed power (stick not pulled) */
    HPath    p[HUD_TRACE_MAXB];
    /* appended v2 fields: the renderer's extras */
    float    cue_x, cue_y;  /* engine cue-ball REST position (table units) */
    int32_t  cue_potted;    /* 1 = the cue went down: no rest marker */
    float    pot_raw;       /* verdict servo: the raw power that potted; -1 none */
    int32_t  cand;          /* which ranked candidate produced this trace */
} HTrace;

/* solver result */
typedef struct {
    int     pocket;      /* 0..5 = TL,TR,BL,BR,TM,BM */
    int     target;      /* ball id */
    int     feasible;
    int     blocked;     /* blocker ball id, -1 if none */
    double  gx, gy;      /* ghost ball */
    double  ux, uy;      /* ball -> pocket unit */
    double  dx, dy;      /* cue -> ghost unit (aim direction) */
    double  cut;         /* dot(d, u) */
    double  v0, raw, score;
} HSol;

/* ---- value hunt (debug aid) ---------------------------------------------- */
/* Asynchronous value scan over every writable mapping. The caller only fills in
 * the request and returns; the discovery thread does the work and logs hits, so
 * a multi-GB sweep never blocks the injected call. */
#define HUD_HUNT_MAGIC 0x48554E54u   /* "HUNT" */
typedef struct {
    uint32_t magic;
    uint32_t mode;      /* 0 = double, 1 = float, 2 = int32 */
    double   lo, hi;
    uint32_t max_hits;
    uint32_t pad;
} HudHunt;

__attribute__((visibility("default"))) void hud_hunt(HudHunt *req);

/* ---- exports (visibility default) ---------------------------------------- */
__attribute__((visibility("default"))) int  hud_boot(HudCfg *cfg);
__attribute__((visibility("default"))) void hud_off(void);
__attribute__((visibility("default"))) int  hud_status(void);
__attribute__((visibility("default"))) unsigned hud_frames(void);

/* the swap wrapper -- address is stored into the game's pointer */
__attribute__((visibility("default"))) unsigned char hud_swap(void *dpy, void *surf);

/* ---- log ----------------------------------------------------------------- */
void hud_log_init(void);
void hud_log(const char *fmt, ...);
const char *hud_data_dir(void);
int  hud_kill_switch(void);

/* ---- maps / ELF ----------------------------------------------------------- */
typedef struct {
    uintptr_t start, end;
    int       prot;          /* PROT_* */
    uint32_t  path_off;      /* into g_maps_paths, 0 = anonymous */
} HudMap;

typedef struct {
    uintptr_t   start, end, off;
    int         prot;
    const char *path;
} HudMapPub;

int       hud_maps_refresh(void);
int       hud_maps_parse(char *buf, size_t n);
int       hud_maps_iter(int index, HudMapPub *out);
int       hud_maps_count(void);
int       hud_map_prot(uintptr_t addr);
int       hud_addr_ok(uintptr_t addr, size_t len, int need_write);
uintptr_t hud_engine_base(void);
uintptr_t hud_module_base(const char *needle);
int       hud_elf_sym(uintptr_t base, const char *name, uintptr_t *out);
int       hud_elf_got_slots(uintptr_t base, const char *name,
                            uintptr_t *slots, int max_slots);
int       hud_read(uintptr_t addr, void *dst, size_t len);

/* ---- hook ----------------------------------------------------------------- */
int  hud_hook_install(void);
void hud_hook_revert(void);
void hud_hook_set_enabled(int on);
int  hud_hook_escalate(void);
int  hud_hook_tier(void);
void hud_refresh_balls(HudSnap *s);
int  hud_hook_slots(void);
uintptr_t hud_hook_slot0(void);
void hud_hook_set_engine_fallback(int on);
void hud_hook_set_selftest(int on);
/* Patch physics_step's ball fetch and report the rack array it dereferences.
 * Returns the current value (0 until the engine runs a live rack). */
int hud_hook_fetch_install(uintptr_t fetch);
uintptr_t hud_fetch_array(void);
unsigned hud_frame_count(void);

/* ---- discovery ------------------------------------------------------------ */
void hud_scan_start(const HudCfg *cfg);
void hud_scan_kick(void);
void hud_scan_rescan(void);
int  hud_snapshot_read(HudSnap *out);
void hud_scan_stop(void);

/* ---- solver --------------------------------------------------------------- */
int hud_solve_best(const HudSnap *s, int target_bid, HSol *out);
/* Up to `max` feasible shots, best first. Returns how many were written. */
int hud_solve_rank(const HudSnap *s, int target_bid, int max, HSol *out);
double hud_sin(double x);
double hud_cos(double x);

/* ---- engine simulation ---------------------------------------------------- */
int  hud_sim_poll(const HudSnap *s);   /* state machine; discovery thread only */
int  hud_trace_read(HTrace *out);      /* 0 = a trace is available */
void hud_sim_cancel(void);
void hud_sim_probe(void);              /* host-callable: the fork probe */
void hud_sim_probe_run(void);          /* discovery thread runs the matrix */
int  hud_sim_probe_render_pending(void);
void hud_sim_probe_render_once(void);  /* one clone from the render thread */
int  hud_mode(void);
void hud_mode_refresh(void);           /* re-reads <dir>/hud.mode, 1 Hz */
void hud_mode_set(int mode);
void hud_sim_set_step(uintptr_t step);
int  hud_live_structs(unsigned char *dst, uint64_t ids[16], int *n_out);
int  hud_is_table(uintptr_t addr);
uint64_t hud_digest_balls(const int32_t *id, const int32_t *st,
                          const double *x, const double *y, int n);

/* ---- gl ------------------------------------------------------------------- */
int  hud_gl_draw(const HudSnap *s, const HSol *sol, const HTrace *tr);
int  hud_gl_selftest(void);
void hud_gl_set_marker(int on);
void hud_gl_set_affine(const double *a);   /* HudCfg.affine: world -> pixels */
void hud_gl_shutdown(void);

#endif /* HUD_H */
