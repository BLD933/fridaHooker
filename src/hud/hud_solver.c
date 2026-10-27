/* hud_solver.c -- direct-shot solver, C port of game/aim_solver.py.
 *
 * Only the direct-pot branch of solve_pocket plus first_blocker. No libm:
 * sqrt is a single instruction, acos/atan2 are small polynomials (the angle
 * only feeds a score and a log line).
 */
#define _GNU_SOURCE
#include "hud.h"

#include <math.h>
#include <string.h>

#define PI      3.14159265358979323846
#define TWO_PI  6.28318530717958647692

typedef struct { double x, y; } P2;

static const P2 POCKETS[6] = {
    { -HUD_HL + HUD_R_BALL,  HUD_HW - HUD_R_BALL },  /* TL */
    {  HUD_HL - HUD_R_BALL,  HUD_HW - HUD_R_BALL },  /* TR */
    { -HUD_HL + HUD_R_BALL, -HUD_HW + HUD_R_BALL },  /* BL */
    {  HUD_HL - HUD_R_BALL, -HUD_HW + HUD_R_BALL },  /* BR */
    {  0.0,                  HUD_HW - HUD_R_BALL },  /* TM */
    {  0.0,                 -HUD_HW + HUD_R_BALL },  /* BM */
};
static const double POCKET_RADII[6] = { 8.5, 8.5, 8.5, 8.5, 6.8, 6.8 };

double hud_sin(double x)
{
    double x2, r;
    x -= TWO_PI * (double)(long long)(x / TWO_PI + (x >= 0 ? 0.5 : -0.5));
    x2 = x * x;
    r = 1.0 - x2 / 6.0 + x2 * x2 / 120.0 - x2 * x2 * x2 / 5040.0
        + x2 * x2 * x2 * x2 / 362880.0 - x2 * x2 * x2 * x2 * x2 / 39916800.0;
    return x * r;
}

double hud_cos(double x) { return hud_sin(x + PI * 0.5); }

/* Abramowitz & Stegun 4.4.45, |err| < 2e-8 on [-1,1] */
static double hud_acos(double x)
{
    double a, r;
    if (x <= -1.0) return PI;
    if (x >= 1.0) return 0.0;
    a = 1.5707288 + x * (-0.2121144 + x * (0.0742610 - x * 0.0187293));
    r = a * sqrt(1.0 - x);
    return r;
}

static const HBall *find_ball(const HudSnap *s, int id)
{
    for (int i = 0; i < 16; i++)
        if (s->b[i].id == id && s->b[i].state == 1) return &s->b[i];
    return NULL;
}

static int first_blocker(const HudSnap *s, double x0, double y0,
                         double x1, double y1, int skip_id, int skip_cue)
{
    double dx = x1 - x0, dy = y1 - y0;
    double l2 = dx * dx + dy * dy;
    double bestf = 2.0;
    int best = -1;
    if (l2 <= 1e-9) return -1;
    for (int i = 0; i < 16; i++) {
        const HBall *b = &s->b[i];
        double f, px, py, d2;
        if (b->state != 1) continue;
        if (b->id == skip_id) continue;
        if (skip_cue && b->id == 0) continue;
        f = ((b->x - x0) * dx + (b->y - y0) * dy) / l2;
        if (f <= 0.0 || f >= 1.0 || f >= bestf) continue;
        px = x0 + f * dx;
        py = y0 + f * dy;
        d2 = (b->x - px) * (b->x - px) + (b->y - py) * (b->y - py);
        if (d2 < (HUD_R2 - 1e-6) * (HUD_R2 - 1e-6)) {
            best = b->id;
            bestf = f;
        }
    }
    return best;
}

static int solve_one(const HudSnap *s, const HBall *cue, const HBall *tb,
                     int pocket, double k_base, HSol *out)
{
    const P2 *pk = &POCKETS[pocket];
    double bx = tb->x, by = tb->y, cx = cue->x, cy = cue->y;
    double px = pk->x, py = pk->y;
    double wx, wy, dist_p, ux, uy, gx, gy, cgx, cgy, dist_cg, dx, dy, cut;
    double tx, ty, tlen, v_target, v_impact, v0, ratio, raw;
    int cue_blocker, target_blocker, scratch = 0;

    wx = px - bx;
    wy = py - by;
    dist_p = sqrt(wx * wx + wy * wy);
    if (dist_p < 1e-4) return 0;
    ux = wx / dist_p;
    uy = wy / dist_p;
    gx = bx - HUD_R2 * ux;
    gy = by - HUD_R2 * uy;

    cgx = gx - cx;
    cgy = gy - cy;
    dist_cg = sqrt(cgx * cgx + cgy * cgy);
    if (dist_cg < 1e-4) return 0;
    dx = cgx / dist_cg;
    dy = cgy / dist_cg;

    cut = dx * ux + dy * uy;
    if (cut > 1.0) cut = 1.0;
    if (cut < -1.0) cut = -1.0;

    cue_blocker = first_blocker(s, cx, cy, gx, gy, tb->id, 1);
    target_blocker = first_blocker(s, bx, by, px, py, tb->id, 0);

    tx = dx - cut * ux;
    ty = dy - cut * uy;
    tlen = sqrt(tx * tx + ty * ty);
    if (tlen > 1e-3) {
        for (int i = 0; i < 6; i++) {
            double swx = POCKETS[i].x - gx;
            double swy = POCKETS[i].y - gy;
            double proj = (swx * tx + swy * ty) / tlen;
            if (proj > 2.0) {
                double perp2 = (swx * swx + swy * swy) - proj * proj;
                if (perp2 < POCKET_RADII[i] * POCKET_RADII[i]) {
                    scratch = 1;
                    break;
                }
            }
        }
    }

    v_target = sqrt(HUD_DRAG * dist_p + 150.0);
    v_impact = v_target / (cut > 0.12 ? cut : 0.12);
    v0 = sqrt(v_impact * v_impact + HUD_DRAG * dist_cg);
    ratio = v0 / k_base;
    if (ratio > 0.999) ratio = 0.999;
    raw = 1.0 - (1.0 - ratio) * (1.0 - ratio);
    if (raw < 0.0) raw = 0.0;
    if (raw > 1.0) raw = 1.0;

    out->pocket = pocket;
    out->target = tb->id;
    out->gx = gx;
    out->gy = gy;
    out->ux = ux;
    out->uy = uy;
    out->dx = dx;
    out->dy = dy;
    out->cut = cut;
    out->v0 = v0;
    out->raw = raw;
    out->blocked = cue_blocker >= 0 ? cue_blocker : target_blocker;
    out->feasible = (cut > 0.15) && cue_blocker < 0 && target_blocker < 0 && !scratch;
    out->score = (1.0 - hud_acos(cut) / (PI * 0.5)) * cut;
    return 1;
}

/* Only the balls this turn may legally hit first: the player's group, and the 8
 * once that group is clear. grp 0 means the table is open or undecided, where
 * any ball except the 8 is legal. */
static int legal_target(int id, int grp, int eight_ok)
{
#ifdef HUD_HOST_TEST
    /* The harness checks geometry against the Python reference, which knows
     * nothing about groups, so the rule is compiled out there. */
    (void)grp; (void)eight_ok; (void)id;
    return 1;
#else
    if (id == 8) return eight_ok;
    if (grp == 0) return 1;
    if (grp == 1) return id >= 1 && id <= 7;
    return id >= 9 && id <= 15;
#endif
}

/* 16 balls x 6 pockets is the whole candidate space, so a full sort is free. */
typedef struct { HSol sol; double sc; } HRanked;

int hud_solve_rank(const HudSnap *s, int target_bid, int max, HSol *out)
{
    const HBall *cue = find_ball(s, 0);
    HRanked r[96];
    int n = 0, grp = s->my_group, eight_ok = 0;

    if (!cue || cue->state != 1 || !out || max <= 0) return -1;
    /* A zero k_base makes every raw 1.0 (ratio -> inf, clamped), so the solver
     * would hand out full-power shots that the sim then arms at v=0.  The
     * snapshot always carries a live value; refuse anything else. */
    if (!(s->k_base > 1.0)) return -1;
    /* Unknown group: say nothing rather than point at the opponent's ball. */
    if (grp < 0) return -1;

    /* The 8 is only on offer once nothing of ours is left (or, on an open
     * table, once every object ball is gone). */
    if (grp == 0) {
        eight_ok = 1;
        for (int i = 0; i < 16; i++)
            if (s->b[i].state == 1 && s->b[i].id != 0 && s->b[i].id != 8) eight_ok = 0;
    } else if (grp > 0) {
        eight_ok = 1;
        for (int i = 0; i < 16; i++)
            if (s->b[i].state == 1 && legal_target(s->b[i].id, grp, 0)) eight_ok = 0;
    }

    for (int i = 0; i < 16; i++) {
        const HBall *tb = &s->b[i];
        HSol cand;
        if (tb->state != 1 || tb->id == 0) continue;
        if (target_bid >= 0) {
            if (tb->id != target_bid) continue;
        } else if (!legal_target(tb->id, grp, eight_ok)) {
            continue;
        }
        for (int p = 0; p < 6; p++) {
            /* Lower numbers first: without knowing the player's group the safe
             * heuristic is the smallest legal ball, and the 8 goes last. */
            double bias = 0.01 * (double)tb->id + (tb->id == 8 ? 1.0 : 0.0);
            double sc;
            int j;
            if (!solve_one(s, cue, tb, p, s->k_base, &cand)) continue;
            if (!cand.feasible) continue;
            sc = cand.score - bias;
            j = n;
            while (j > 0 && r[j - 1].sc < sc) { r[j] = r[j - 1]; j--; }
            r[j].sol = cand;
            r[j].sc = sc;
            n++;
        }
    }
    if (!n) return -1;
    if (max > n) max = n;
    for (int i = 0; i < max; i++) out[i] = r[i].sol;
    return max;
}

int hud_solve_best(const HudSnap *s, int target_bid, HSol *out)
{
    return hud_solve_rank(s, target_bid, 1, out) == 1 ? 0 : -1;
}

#ifdef HUD_HOST_TEST
#include <stdio.h>

int main(void)
{
    double k_base;
    int target, n;

    while (scanf("%lf %d %d", &k_base, &target, &n) == 3) {
        HudSnap s;
        HSol sol;
        int rc;
        memset(&s, 0, sizeof(s));
        s.k_base = k_base;
        s.my_group = 0;
        for (int i = 0; i < n && i < 16; i++) {
            scanf("%lf %lf %d %d", &s.b[i].x, &s.b[i].y, &s.b[i].state, &s.b[i].id);
        }
        rc = hud_solve_best(&s, target, &sol);
        if (rc != 0) {
            printf("-1 -1 0 0 0 0 0\n");
        } else {
            printf("%d %d %.9f %.6f %.6f %.9f %.9f\n",
                   sol.feasible, sol.pocket, sol.raw, sol.gx, sol.gy,
                   sol.cut, sol.score);
        }
        fflush(stdout);
    }
    return 0;
}
#endif
