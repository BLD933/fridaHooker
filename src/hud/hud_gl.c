/* hud_gl.c -- minimal GLES2 overlay drawn inside eglSwapBuffers.
 *
 * Everything is triangles: glLineWidth clamps to 1 on most GLES drivers, so a
 * "line" is a quad. State is saved and restored around the pass because GLES2
 * has no glPushAttrib.
 */
#define _GNU_SOURCE
#include "hud.h"

#include <dlfcn.h>
#include <string.h>
#include <time.h>

/* ---- trajectory morph -----------------------------------------------------
 * A new sim's path replaces the old one; drawing it directly reads as a jump.
 * Instead the latest trace is blended in over ~100 ms: matching paths (by ball
 * id) glide point-by-point from the previous positions to the new ones.  The
 * blend is materialized whenever a newer trace arrives mid-morph, so chained
 * updates stay pop-free. */
static HTrace   g_m_from, g_m_cur;
static uint64_t g_m_key;                   /* 0 = nothing drawn yet */
static double   g_m_t0;

/* per-candidate verdict cache: every candidate's latest trace stays on the
 * table until the rack changes, so all options are visible at once */
static HTrace   g_cand_tr[3];
static int      g_cand_ok[3];
static uint64_t g_cand_rack;
static int      g_v_latest = -1;

#define MORPH_SECS 0.1

static double mono_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static float morph_m(void)
{
    float m = (float)((mono_s() - g_m_t0) / MORPH_SECS);
    return m >= 1.0f ? 1.0f : (m < 0.0f ? 0.0f : m);
}

/* hp := lerp(op, hp, m).  Correspondence by fractional index along each
 * polyline: both describe the same shot, so equal fraction ~ equal stage. */
static void path_lerp(HPath *hp, const HPath *op, float m)
{
    for (int k = 0; k < hp->n; k++) {
        float f = (hp->n > 1) ? (float)k / (float)(hp->n - 1) : 0.0f;
        float oi = f * (float)(op->n - 1);
        int o0 = (int)oi, o1 = o0 + 1 < op->n ? o0 + 1 : o0;
        float fr = oi - (float)o0;
        float bx = hp->xy[k * 2],     by = hp->xy[k * 2 + 1];
        float ax = op->xy[o0 * 2]     + (op->xy[o1 * 2]     - op->xy[o0 * 2])     * fr;
        float ay = op->xy[o0 * 2 + 1] + (op->xy[o1 * 2 + 1] - op->xy[o0 * 2 + 1]) * fr;
        hp->xy[k * 2]     = ax + (bx - ax) * m;
        hp->xy[k * 2 + 1] = ay + (by - ay) * m;
    }
}

/* dst := b, with b's paths blended from what dst showed before (matched by
 * ball id).  dst may alias the previously displayed trace. */
static void blend_into(HTrace *dst, const HTrace *b, float m)
{
    static HTrace old;                  /* what was on screen (33 KB: not stack) */
    old = *dst;
    *dst = *b;
    if (m >= 1.0f) return;
    for (int j = 0; j < dst->npaths; j++) {
        HPath *bp = &dst->p[j];
        for (int i = 0; i < old.npaths; i++)
            if (old.p[i].id == bp->id && old.p[i].n >= 2) {
                path_lerp(bp, &old.p[i], m);
                break;
            }
    }
}

/* ---- constants ------------------------------------------------------------ */
#define GL_TRIANGLES 0x0004
#define GL_FLOAT 0x1406
#define GL_BLEND 0x0BE2
#define GL_DEPTH_TEST 0x0B71
#define GL_CULL_FACE 0x0B44
#define GL_SCISSOR_TEST 0x0C11
#define GL_STENCIL_TEST 0x0B90
#define GL_SRC_ALPHA 0x0302
#define GL_ONE_MINUS_SRC_ALPHA 0x0303
#define GL_TEXTURE_2D 0x0DE1
#define GL_CURRENT_PROGRAM 0x8B8D
#define GL_ARRAY_BUFFER 0x8892
#define GL_ELEMENT_ARRAY_BUFFER 0x8893
#define GL_ARRAY_BUFFER_BINDING 0x8894
#define GL_ELEMENT_ARRAY_BUFFER_BINDING 0x8895
#define GL_ACTIVE_TEXTURE 0x84E0
#define GL_TEXTURE_BINDING_2D 0x8069
#define GL_BLEND_SRC_RGB 0x80C9
#define GL_BLEND_DST_RGB 0x80C8
#define GL_BLEND_SRC_ALPHA 0x80CB
#define GL_BLEND_DST_ALPHA 0x80CA
#define GL_BLEND_EQUATION_RGB 0x8009
#define GL_BLEND_EQUATION_ALPHA 0x883D
#define GL_DEPTH_FUNC 0x0B74
#define GL_CULL_FACE_MODE 0x0B45
#define GL_FRONT_FACE 0x0B46
#define GL_SCISSOR_BOX 0x0C10
#define GL_VIEWPORT 0x0BA2
#define GL_FRAMEBUFFER 0x8D40
#define GL_RGBA 0x1908
#define GL_UNSIGNED_BYTE 0x1401
#define GL_FRAMEBUFFER_BINDING 0x8CA6
#define GL_DEPTH_WRITEMASK 0x0B72
#define GL_COLOR_WRITEMASK 0x0C23
#define GL_VERTEX_ATTRIB_ARRAY_ENABLED 0x8622
#define GL_VERTEX_ATTRIB_ARRAY_SIZE 0x8623
#define GL_VERTEX_ATTRIB_ARRAY_STRIDE 0x8624
#define GL_VERTEX_ATTRIB_ARRAY_TYPE 0x8625
#define GL_VERTEX_ATTRIB_ARRAY_NORMALIZED 0x886A
#define GL_VERTEX_ATTRIB_ARRAY_POINTER 0x8645
#define GL_VERTEX_ATTRIB_ARRAY_BUFFER_BINDING 0x889F
#define GL_VERTEX_ARRAY_BINDING 0x85B5
#define GL_COMPILE_STATUS 0x8B81
#define GL_LINK_STATUS 0x8B82
#define GL_VERSION 0x1F02
#define GL_NO_ERROR 0
#define GL_DYNAMIC_DRAW 0x88E8

typedef unsigned int GLenum;
typedef unsigned int GLuint;
typedef int GLint;
typedef int GLsizei;
typedef float GLfloat;
typedef char GLchar;
typedef void GLvoid;
typedef unsigned char GLboolean;

static struct {
    void (*GetIntegerv)(GLenum, GLint *);
    void (*GetBooleanv)(GLenum, GLboolean *);
    void (*GetVertexAttribiv)(GLuint, GLenum, GLint *);
    void (*GetVertexAttribPointerv)(GLuint, GLenum, void **);
    GLboolean (*IsEnabled)(GLenum);
    GLenum (*GetError)(void);
    const unsigned char *(*GetString)(GLenum);
    GLuint (*CreateShader)(GLenum);
    void (*ShaderSource)(GLuint, GLsizei, const GLchar *const *, const GLint *);
    void (*CompileShader)(GLuint);
    void (*GetShaderiv)(GLuint, GLenum, GLint *);
    GLuint (*CreateProgram)(void);
    void (*AttachShader)(GLuint, GLuint);
    void (*BindAttribLocation)(GLuint, GLuint, const GLchar *);
    void (*LinkProgram)(GLuint);
    void (*GetProgramiv)(GLuint, GLenum, GLint *);
    void (*UseProgram)(GLuint);
    GLint (*GetAttribLocation)(GLuint, const GLchar *);
    GLint (*GetUniformLocation)(GLuint, const GLchar *);
    void (*Uniform4f)(GLint, GLfloat, GLfloat, GLfloat, GLfloat);
    void (*GenBuffers)(GLsizei, GLuint *);
    void (*BindBuffer)(GLenum, GLuint);
    void (*BufferData)(GLenum, long, const void *, GLenum);
    void (*BufferSubData)(GLenum, long, long, const void *);
    void (*EnableVertexAttribArray)(GLuint);
    void (*DisableVertexAttribArray)(GLuint);
    void (*VertexAttribPointer)(GLuint, GLint, GLenum, GLboolean, GLsizei, const void *);
    void (*DrawArrays)(GLenum, GLint, GLsizei);
    void (*Enable)(GLenum);
    void (*Disable)(GLenum);
    void (*BlendFunc)(GLenum, GLenum);
    void (*BlendEquation)(GLenum);
    void (*DepthFunc)(GLenum);
    void (*DepthMask)(GLboolean);
    void (*ColorMask)(GLboolean, GLboolean, GLboolean, GLboolean);
    void (*CullFace)(GLenum);
    void (*FrontFace)(GLenum);
    void (*Scissor)(GLint, GLint, GLsizei, GLsizei);
    void (*Viewport)(GLint, GLint, GLsizei, GLsizei);
    void (*ActiveTexture)(GLenum);
    void (*BindTexture)(GLenum, GLuint);
    void (*GenVertexArrays)(GLsizei, GLuint *);
    void (*BindVertexArray)(GLuint);
    void (*BindFramebuffer)(GLenum, GLuint);
    void (*ReadPixels)(GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void *);
} gl;

static int   g_state;        /* 0 unresolved, 1 ready, -1 dead */
static GLuint g_prog, g_vbo, g_vao;
static GLint  g_u_color, g_a_pos;
static int   g_errors;
static int   g_init_fails;
static int   g_es3;

static float g_v[32768];
static int   g_nv;
static long  g_drop;
static int   g_vp_w = 1600, g_vp_h = 720;
static int   g_selftest_marker;

void hud_gl_set_marker(int on) { g_selftest_marker = on ? 1 : 0; }
/* Refitted against measured ball centres (11 balls, residuals < 2 px). */
static double g_aff[4] = { 799.808, 3.86762, 413.066, 3.90276 };

/* The host fits the world->pixel transform per device and sends it in
 * HudCfg.affine.  Nothing used to copy it in, so every device silently drew
 * with the default fit -- correct on the phone it was measured on, off by a
 * few pixels everywhere else. */
void hud_gl_set_affine(const double *a)
{
    if (!a || !(a[1] > 0.1) || !(a[3] > 0.1)) return;
    for (int i = 0; i < 4; i++) g_aff[i] = a[i];
    hud_log("gl: affine off=%.3f,%.3f scale=%.5f,%.5f", a[0], a[2], a[1], a[3]);
}

/* The exported entry points carry the gl prefix; the struct fields do not. */
#define LOAD(name) do { *(void **)(&gl.name) = dlsym(h, "gl" #name); \
    if (!gl.name) { hud_log("gl: missing gl%s", #name); return -1; } } while (0)

static int load_gl(void)
{
    void *h = dlopen("libGLESv2.so", RTLD_NOW | RTLD_NOLOAD);
    if (!h) h = dlopen("libGLESv2_mtk.so", RTLD_NOW | RTLD_NOLOAD);
    if (!h) h = dlopen("libGLESv2.so", RTLD_NOW);
    if (!h) { hud_log("gl: no libGLESv2"); return -1; }

    LOAD(GetIntegerv); LOAD(GetBooleanv); LOAD(GetVertexAttribiv);
    LOAD(GetVertexAttribPointerv); LOAD(IsEnabled); LOAD(GetError); LOAD(GetString);
    LOAD(CreateShader); LOAD(ShaderSource); LOAD(CompileShader); LOAD(GetShaderiv);
    LOAD(CreateProgram); LOAD(AttachShader); LOAD(BindAttribLocation);
    LOAD(LinkProgram); LOAD(GetProgramiv);
    LOAD(UseProgram); LOAD(GetAttribLocation); LOAD(GetUniformLocation); LOAD(Uniform4f);
    LOAD(GenBuffers); LOAD(BindBuffer); LOAD(BufferData); LOAD(BufferSubData);
    LOAD(EnableVertexAttribArray); LOAD(DisableVertexAttribArray);
    LOAD(VertexAttribPointer); LOAD(DrawArrays);
    LOAD(Enable); LOAD(Disable); LOAD(BlendFunc); LOAD(BlendEquation);
    LOAD(DepthFunc); LOAD(DepthMask); LOAD(ColorMask); LOAD(CullFace);
    LOAD(FrontFace); LOAD(Scissor); LOAD(Viewport); LOAD(ActiveTexture); LOAD(BindTexture);
    LOAD(BindFramebuffer); LOAD(ReadPixels);

    /* ES3 extras are optional */
    *(void **)(&gl.GenVertexArrays) = dlsym(h, "glGenVertexArrays");
    *(void **)(&gl.BindVertexArray) = dlsym(h, "glBindVertexArray");

    {
        const unsigned char *ver = gl.GetString(GL_VERSION);
        g_es3 = ver && strstr((const char *)ver, "OpenGL ES 3") != NULL;
        hud_log("gl: version=%s", ver ? (const char *)ver : "?");
    }
    return 0;
}

static GLuint compile(GLenum type, const char *src)
{
    GLuint s = gl.CreateShader(type);
    GLint ok = 0;
    gl.ShaderSource(s, 1, &src, NULL);
    gl.CompileShader(s);
    gl.GetShaderiv(s, GL_COMPILE_STATUS, &ok);
    if (!ok) { hud_log("gl: shader compile failed"); return 0; }
    return s;
}

static int init_program(void)
{
    static const char *vs =
        "attribute vec2 a_pos;\n"
        "void main(){ gl_Position = vec4(a_pos, 0.0, 1.0); }\n";
    static const char *fs =
        "precision mediump float;\n"
        "uniform vec4 u_color;\n"
        "void main(){ gl_FragColor = u_color; }\n";
    GLuint v, f;
    GLint ok = 0;

    v = compile(0x8B31 /* GL_VERTEX_SHADER */, vs);
    f = compile(0x8B30 /* GL_FRAGMENT_SHADER */, fs);
    if (!v || !f) return -1;
    g_prog = gl.CreateProgram();
    gl.AttachShader(g_prog, v);
    gl.AttachShader(g_prog, f);
    gl.BindAttribLocation(g_prog, 0, "a_pos");   /* keep save/restore to slot 0 */
    gl.LinkProgram(g_prog);
    gl.GetProgramiv(g_prog, GL_LINK_STATUS, &ok);
    if (!ok) { hud_log("gl: link failed"); g_prog = 0; return -1; }
    g_a_pos = gl.GetAttribLocation(g_prog, "a_pos");
    g_u_color = gl.GetUniformLocation(g_prog, "u_color");
    gl.GenBuffers(1, &g_vbo);
    gl.BindBuffer(GL_ARRAY_BUFFER, g_vbo);
    gl.BufferData(GL_ARRAY_BUFFER, (long)sizeof(g_v), NULL, GL_DYNAMIC_DRAW);
    if (g_es3 && gl.GenVertexArrays) gl.GenVertexArrays(1, &g_vao);
    return 0;
}

/* ---- geometry ------------------------------------------------------------- */

static void w2p(double wx, double wy, float *sx, float *sy)
{
    *sx = (float)((wx * g_aff[1] + g_aff[0]) * ((double)g_vp_w / 1600.0));
    *sy = (float)((g_aff[2] - wy * g_aff[3]) * ((double)g_vp_h / 720.0));
}

static void push(float x, float y)
{
    if (g_nv >= (int)(sizeof(g_v) / (2 * sizeof(float)))) {
        g_drop++;
        if (g_drop == 1 || (g_drop % 50000) == 0)
            hud_log("gl: dropped %ld vertices (overflow)", g_drop);
        return;
    }
    g_v[g_nv * 2] = x;
    g_v[g_nv * 2 + 1] = y;
    g_nv++;
}

/* Pocket table coordinates (table units), shared with the solver. */
static void pocket_xy(int i, double *x, double *y)
{
    static const double px[6] = { -HUD_HL + HUD_R_BALL, HUD_HL - HUD_R_BALL,
                                  -HUD_HL + HUD_R_BALL, HUD_HL - HUD_R_BALL, 0.0, 0.0 };
    static const double py[6] = { HUD_HW - HUD_R_BALL, HUD_HW - HUD_R_BALL,
                                  -HUD_HW + HUD_R_BALL, -HUD_HW + HUD_R_BALL,
                                  HUD_HW - HUD_R_BALL, -HUD_HW + HUD_R_BALL };
    if (i < 0 || i > 5) { *x = 0; *y = 0; return; }
    *x = px[i]; *y = py[i];
}

static void push_ndc(float sx, float sy)
{
    push(2.0f * sx / (float)g_vp_w - 1.0f, 1.0f - 2.0f * sy / (float)g_vp_h);
}

/* a line as a quad, in viewport pixels */
static void rect_px(float x0, float y0, float x1, float y1)
{
    push_ndc(x0, y0); push_ndc(x1, y0); push_ndc(x0, y1);
    push_ndc(x1, y0); push_ndc(x1, y1); push_ndc(x0, y1);
}

static void line_px(float x0, float y0, float x1, float y1, float w)
{
    float dx = x1 - x0, dy = y1 - y0;
    float len = (float)__builtin_sqrt((double)(dx * dx + dy * dy));
    float px, py;
    if (len < 0.001f) return;
    px = -dy / len * w * 0.5f;
    py = dx / len * w * 0.5f;
    push_ndc(x0 + px, y0 + py); push_ndc(x0 - px, y0 - py); push_ndc(x1 + px, y1 + py);
    push_ndc(x1 + px, y1 + py); push_ndc(x0 - px, y0 - py); push_ndc(x1 - px, y1 - py);
}

static void ring_px(float cx, float cy, float r, int seg, float w)
{
    for (int i = 0; i < seg; i++) {
        double a0 = 2.0 * 3.14159265358979323846 * i / seg;
        double a1 = 2.0 * 3.14159265358979323846 * (i + 1) / seg;
        float x0 = cx + (float)(r * hud_cos(a0));
        float y0 = cy + (float)(r * hud_sin(a0));
        float x1 = cx + (float)(r * hud_cos(a1));
        float y1 = cy + (float)(r * hud_sin(a1));
        line_px(x0, y0, x1, y1, w);
    }
}

static void flush(GLint loc, float r, float g, float b, float a)
{
    if (!g_nv) return;
    gl.BindBuffer(GL_ARRAY_BUFFER, g_vbo);
    gl.BufferSubData(GL_ARRAY_BUFFER, 0, (long)g_nv * 2 * (long)sizeof(float), g_v);
    gl.Uniform4f(loc, r, g, b, a);
    gl.DrawArrays(GL_TRIANGLES, 0, g_nv);
    g_nv = 0;
}

/* ---- state ---------------------------------------------------------------- */

typedef struct {
    GLint program, abuf, ebuf, active_tex, tex2d, bsrc_rgb, bdst_rgb;
    GLint bsrc_a, bdst_a, beq_rgb, beq_a, depth_func, cull_mode, front_face;
    GLint scissor[4], viewport[4], vao, fb;
    GLint attr_en, attr_size, attr_type, attr_stride, attr_norm, attr_buf;
    void *attr_ptr;
    GLboolean blend, depth, cull, scissor_en, stencil_en;
    GLboolean depth_mask, color_mask[4];
} GlSaved;

static void state_save(GlSaved *s)
{
    memset(s, 0, sizeof(*s));
    gl.GetIntegerv(GL_CURRENT_PROGRAM, &s->program);
    gl.GetIntegerv(GL_ARRAY_BUFFER_BINDING, &s->abuf);
    gl.GetIntegerv(GL_ELEMENT_ARRAY_BUFFER_BINDING, &s->ebuf);
    gl.GetIntegerv(GL_ACTIVE_TEXTURE, &s->active_tex);
    gl.GetIntegerv(GL_TEXTURE_BINDING_2D, &s->tex2d);
    gl.GetIntegerv(GL_BLEND_SRC_RGB, &s->bsrc_rgb);
    gl.GetIntegerv(GL_BLEND_DST_RGB, &s->bdst_rgb);
    gl.GetIntegerv(GL_BLEND_SRC_ALPHA, &s->bsrc_a);
    gl.GetIntegerv(GL_BLEND_DST_ALPHA, &s->bdst_a);
    gl.GetIntegerv(GL_BLEND_EQUATION_RGB, &s->beq_rgb);
    gl.GetIntegerv(GL_BLEND_EQUATION_ALPHA, &s->beq_a);
    gl.GetIntegerv(GL_DEPTH_FUNC, &s->depth_func);
    gl.GetIntegerv(GL_CULL_FACE_MODE, &s->cull_mode);
    gl.GetIntegerv(GL_FRONT_FACE, &s->front_face);
    gl.GetIntegerv(GL_SCISSOR_BOX, s->scissor);
    gl.GetIntegerv(GL_VIEWPORT, s->viewport);
    gl.GetIntegerv(GL_FRAMEBUFFER_BINDING, &s->fb);
    s->blend = gl.IsEnabled(GL_BLEND);
    s->depth = gl.IsEnabled(GL_DEPTH_TEST);
    s->cull = gl.IsEnabled(GL_CULL_FACE);
    s->scissor_en = gl.IsEnabled(GL_SCISSOR_TEST);
    s->stencil_en = gl.IsEnabled(GL_STENCIL_TEST);
    gl.GetBooleanv(GL_DEPTH_WRITEMASK, &s->depth_mask);
    gl.GetBooleanv(GL_COLOR_WRITEMASK, s->color_mask);
    gl.GetVertexAttribiv(0, GL_VERTEX_ATTRIB_ARRAY_ENABLED, &s->attr_en);
    gl.GetVertexAttribiv(0, GL_VERTEX_ATTRIB_ARRAY_SIZE, &s->attr_size);
    gl.GetVertexAttribiv(0, GL_VERTEX_ATTRIB_ARRAY_TYPE, &s->attr_type);
    gl.GetVertexAttribiv(0, GL_VERTEX_ATTRIB_ARRAY_STRIDE, &s->attr_stride);
    gl.GetVertexAttribiv(0, GL_VERTEX_ATTRIB_ARRAY_NORMALIZED, &s->attr_norm);
    gl.GetVertexAttribiv(0, GL_VERTEX_ATTRIB_ARRAY_BUFFER_BINDING, &s->attr_buf);
    gl.GetVertexAttribPointerv(0, GL_VERTEX_ATTRIB_ARRAY_POINTER, &s->attr_ptr);
    s->vao = 0;
    if (g_es3 && gl.GenVertexArrays) gl.GetIntegerv(GL_VERTEX_ARRAY_BINDING, &s->vao);
}

static void state_restore(const GlSaved *s)
{
    gl.UseProgram((GLuint)s->program);
    gl.BindBuffer(GL_ARRAY_BUFFER, (GLuint)s->abuf);
    gl.BindBuffer(GL_ELEMENT_ARRAY_BUFFER, (GLuint)s->ebuf);
    if (s->attr_en) {
        gl.BindBuffer(GL_ARRAY_BUFFER, (GLuint)s->attr_buf);
        gl.VertexAttribPointer(0, s->attr_size, (GLenum)s->attr_type,
                               (GLboolean)s->attr_norm, s->attr_stride, s->attr_ptr);
        gl.EnableVertexAttribArray(0);
    } else {
        gl.DisableVertexAttribArray(0);
    }
    gl.BindBuffer(GL_ARRAY_BUFFER, (GLuint)s->abuf);
    if (s->blend) gl.Enable(GL_BLEND); else gl.Disable(GL_BLEND);
    gl.BlendFunc((GLenum)s->bsrc_rgb, (GLenum)s->bdst_rgb);
    gl.BlendEquation((GLenum)s->beq_rgb);
    if (s->depth) gl.Enable(GL_DEPTH_TEST); else gl.Disable(GL_DEPTH_TEST);
    gl.DepthFunc((GLenum)s->depth_func);
    gl.DepthMask(s->depth_mask);
    gl.ColorMask(s->color_mask[0], s->color_mask[1], s->color_mask[2], s->color_mask[3]);
    if (s->cull) gl.Enable(GL_CULL_FACE); else gl.Disable(GL_CULL_FACE);
    gl.CullFace((GLenum)s->cull_mode);
    gl.FrontFace((GLenum)s->front_face);
    if (s->scissor_en) gl.Enable(GL_SCISSOR_TEST); else gl.Disable(GL_SCISSOR_TEST);
    gl.Scissor(s->scissor[0], s->scissor[1], s->scissor[2], s->scissor[3]);
    if (s->stencil_en) gl.Enable(GL_STENCIL_TEST);
    gl.Viewport(s->viewport[0], s->viewport[1], s->viewport[2], s->viewport[3]);
    gl.ActiveTexture((GLenum)s->active_tex);
    gl.BindTexture(GL_TEXTURE_2D, (GLuint)s->tex2d);
    gl.BindFramebuffer(GL_FRAMEBUFFER, (GLuint)s->fb);
    if (g_es3 && gl.BindVertexArray) gl.BindVertexArray((GLuint)s->vao);
}

/* ---- draw ----------------------------------------------------------------- */

/* Standard pool colours by ball id.  0 is the cue (kept cyan so the player's
 * own line stays distinct), 1-7 solids, 8 the black (drawn light grey: black on
 * felt is invisible), 9-15 the stripes -- same hue as their solid, lightened. */
static void ball_color(int id, float *r, float *g, float *b)
{
    static const float base[8][3] = {
        { 0.20f, 0.90f, 1.00f },   /* 0 cue    */
        { 1.00f, 0.85f, 0.15f },   /* 1 yellow */
        { 0.15f, 0.35f, 1.00f },   /* 2 blue   */
        { 0.90f, 0.15f, 0.15f },   /* 3 red    */
        { 0.55f, 0.20f, 0.85f },   /* 4 purple */
        { 1.00f, 0.50f, 0.10f },   /* 5 orange */
        { 0.15f, 0.70f, 0.25f },   /* 6 green  */
        { 0.60f, 0.15f, 0.20f },   /* 7 maroon */
    };

    if (id < 0) id = 0;
    if (id == 8) { *r = *g = *b = 0.80f; return; }
    *r = base[id % 8][0];
    *g = base[id % 8][1];
    *b = base[id % 8][2];
    if (id >= 9) {              /* stripe: same hue, lighter */
        *r = *r * 0.80f + 0.20f;
        *g = *g * 0.80f + 0.20f;
        *b = *b * 0.80f + 0.20f;
    }
}

static void draw_snap(const HudSnap *s, const HSol *sol, const HTrace *tr)
{
    GlSaved st;
    float cx, cy, sx, sy;
    float sol_a = (tr && tr->kind == 1) ? 0.3f : 0.85f;

    /* Init failures are retried, not fatal.  The first swap of the process can
     * arrive before the context this thread will use is current, and one
     * failed compile at that instant used to disable the overlay for the rest
     * of the session.  Only a persistent failure gives up. */
    if (g_state == 0) {
        if (load_gl() != 0) {
            if (++g_init_fails > 120) {
                g_state = -1;
                hud_log("gl: no GLESv2 after %d tries, disabled", g_init_fails);
            }
            return;
        }
        g_state = 1;
        g_init_fails = 0;
    }
    if (g_state < 0) return;
    if (!g_prog && init_program() != 0) {
        if (++g_init_fails > 600) {
            g_state = -1;
            hud_log("gl: program init failed %d times, disabled", g_init_fails);
        }
        return;
    }
    g_init_fails = 0;

    state_save(&st);
    /* The engine renders through its own FBO; drawing into whatever is bound
     * at swap time would land in a buffer nobody presents. */
    gl.BindFramebuffer(GL_FRAMEBUFFER, 0);
    if (st.viewport[2] > 0 && st.viewport[3] > 0) {
        g_vp_w = st.viewport[2];
        g_vp_h = st.viewport[3];
    }

    if (g_es3 && gl.BindVertexArray) gl.BindVertexArray(g_vao);
    gl.UseProgram(g_prog);
    gl.BindBuffer(GL_ARRAY_BUFFER, g_vbo);
    gl.EnableVertexAttribArray((GLuint)g_a_pos);
    gl.VertexAttribPointer((GLuint)g_a_pos, 2, GL_FLOAT, 0, 0, NULL);
    gl.Disable(GL_DEPTH_TEST);
    gl.Disable(GL_CULL_FACE);
    gl.Disable(GL_SCISSOR_TEST);
    gl.Disable(GL_STENCIL_TEST);
    gl.ColorMask(1, 1, 1, 1);
    gl.DepthMask(0);
    gl.Enable(GL_BLEND);
    gl.BlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    g_nv = 0;

    /* ball markers */
    {
        static unsigned calls;
        if (++calls == 1 || (calls % 600) == 0) {
            int n = 0;
            for (int i = 0; i < 16; i++) if (s->b[i].state == 1) n++;
            hud_log("gl: draw balls=%d fb_was=%d vp=%dx%d call=%u", n, st.fb,
                    g_vp_w, g_vp_h, calls);
        }
    }
    {
        /* The ball's collision radius, i.e. exactly where it meets another ball.
         * Anything larger reads as a halo that is not centred on the ball. */
        float rb = (float)(HUD_R_BALL * 0.5 * (g_aff[1] + g_aff[3]) *
                           ((double)g_vp_w / 1600.0));
        for (int i = 0; i < 16; i++) {
            if (s->b[i].state != 1 || s->b[i].id == 0) continue;
            w2p(s->b[i].x, s->b[i].y, &sx, &sy);
            ring_px(sx, sy, rb, 40, 2.0f);
        }
        flush(g_u_color, 1.0f, 1.0f, 1.0f, 1.0f);
        g_nv = 0;
        for (int i = 0; i < 16; i++) {
            if (s->b[i].state != 1 || s->b[i].id != 0) continue;
            w2p(s->b[i].x, s->b[i].y, &sx, &sy);
            ring_px(sx, sy, rb, 40, 2.0f);
        }
        flush(g_u_color, 1.0f, 0.9f, 0.15f, 1.0f);
    }

    /* Self-test marker: a solid block whose pixel can be read back, so a broken
     * GL path is distinguishable from a broken solver. Only with flag bit 1. */
    if (g_selftest_marker) {
        g_nv = 0;
        rect_px(40.0f, 40.0f, 140.0f, 140.0f);
        flush(g_u_color, 1.0f, 0.0f, 1.0f, 1.0f);
        {
            static unsigned reads;
            if (++reads == 1 || (reads % 600) == 0) {
                unsigned char px[4] = { 0, 0, 0, 0 };
                GLint vp[4];
                gl.GetIntegerv(GL_VIEWPORT, vp);
                gl.ReadPixels(vp[0] + 90, vp[1] + (GLint)g_vp_h - 90, 1, 1, GL_RGBA,
                              GL_UNSIGNED_BYTE, px);
                hud_log("gl: readback marker=%02x%02x%02x%02x err=%u", px[0], px[1],
                        px[2], px[3], (unsigned)gl.GetError());
            }
        }
    }

    /* current aim direction -- only when the game actually published one, so a
     * stale offset shows nothing instead of a confident wrong line */
    if (s->cue_ok && s->have_aim) {
        for (int i = 0; i < 16; i++) {
            if (s->b[i].id != 0) continue;
            w2p(s->b[i].x, s->b[i].y, &cx, &cy);
            w2p(s->b[i].x + 40.0 * hud_cos(s->aim_rad),
                s->b[i].y + 40.0 * hud_sin(s->aim_rad), &sx, &sy);
            line_px(cx, cy, sx, sy, 3.0f);
            break;
        }
        flush(g_u_color, 0.0f, 0.85f, 1.0f, 0.9f);
    }

    /* When a verdict is published the ghost line becomes the hypothesis: dim it
     * so the engine's measurement is what the eye follows. */
    if (sol && sol->feasible) {
        const HBall *cue = NULL, *tb = NULL;
        for (int i = 0; i < 16; i++) {
            if (s->b[i].id == 0 && s->b[i].state == 1) cue = &s->b[i];
            if (s->b[i].id == sol->target && s->b[i].state == 1) tb = &s->b[i];
        }
        if (cue) {
            w2p(cue->x, cue->y, &cx, &cy);
            w2p(sol->gx, sol->gy, &sx, &sy);
            line_px(cx, cy, sx, sy, 2.0f);
            ring_px(sx, sy, (float)(HUD_R_BALL * 0.5 * (g_aff[1] + g_aff[3]) *
                                    ((double)g_vp_w / 1600.0)), 40, 2.0f);
            flush(g_u_color, 1.0f, 0.85f, 0.2f, 0.85f);
        }
        if (tb) {
            static const double px[6] = { -HUD_HL + HUD_R_BALL, HUD_HL - HUD_R_BALL,
                                          -HUD_HL + HUD_R_BALL, HUD_HL - HUD_R_BALL, 0.0, 0.0 };
            static const double py[6] = { HUD_HW - HUD_R_BALL, HUD_HW - HUD_R_BALL,
                                          -HUD_HW + HUD_R_BALL, -HUD_HW + HUD_R_BALL,
                                          HUD_HW - HUD_R_BALL, -HUD_HW + HUD_R_BALL };
            float px0, py0, px1, py1;
            w2p(tb->x, tb->y, &px0, &py0);
            w2p(px[sol->pocket], py[sol->pocket], &px1, &py1);
            line_px(px0, py0, px1, py1, 2.5f);
            flush(g_u_color, 0.2f, 0.9f, 0.45f, 0.8f);
            g_nv = 0;
            ring_px(px1, py1, 8.0f, 20, 2.5f);
            flush(g_u_color, 0.2f, 0.9f, 0.45f, sol_a);
        }
    }

    /* engine trajectories -- the real paths the game's step() produced.
     * Preview (the player's aim) morphs; verdict candidates are cached per
     * candidate id and drawn TOGETHER so all options are visible at once. */
    if (tr && tr->key && tr->kind == 1 && tr->cand >= 0 && tr->cand < 3) {
        if (tr->rack != g_cand_rack) {
            memset(g_cand_ok, 0, sizeof(g_cand_ok));
            g_v_latest = -1;
            g_cand_rack = tr->rack;
        }
        g_cand_tr[tr->cand] = *tr;
        g_cand_ok[tr->cand] = 1;
        /* The lanes publish in parallel, so "last one in" would make all three
         * take turns being highlighted.  Highlight the one that pots; before
         * any pot, the first candidate that has an answer. */
        if (tr->verdict == 1) g_v_latest = tr->cand;
        else if (g_v_latest < 0) g_v_latest = tr->cand;
    } else if (tr && tr->key && tr->kind == 0 && tr->key != g_m_key) {
        if (g_m_key && tr->rack == g_m_cur.rack) {
            /* Same rack: freeze what is on screen right now as the morph
             * source, so a chained update does not snap. */
            blend_into(&g_m_from, &g_m_cur, morph_m());
        } else {
            /* A new rack shares no geometry with the old one: cut, do not
             * morph.  The draw pairs paths by ball id, and the ids do repeat
             * across racks, so "from" has to be emptied -- passing m=1 to
             * blend_into only made "from" the old rack, which the next 100 ms
             * then dragged every ball from. */
            g_m_from.npaths = 0;
        }
        g_m_cur = *tr;
        g_m_key = tr->key;
        g_m_t0 = mono_s();
    }

    /* --- the player's aim, morphed ------------------------------------- */
    /* The cached trace outlives a mode change, so it must be gated by the mode
     * as well: switching to solver-only used to leave the last engine line on
     * screen forever, because nothing else ever clears g_m_key. */
    /* kind 2 is the exact path re-run from the rest snapshot with the power
     * the game actually fired; it replaces the preview the moment the balls
     * move, which is the point of it. */
    if (g_m_key && (g_m_cur.kind == 0 || g_m_cur.kind == 2) &&
        (hud_mode() & HUD_MODE_PATH)) {
        const HTrace *tr = &g_m_cur;
        float m = morph_m();
        for (int j = 0; j < tr->npaths; j++) {
            HPath hp = tr->p[j];
            float r, g, b, a, x0, y0, x1, y1;
            int is_cue;
            if (hp.n < 2) continue;
            if (m < 1.0f) {
                const HPath *op = NULL;
                for (int i = 0; i < g_m_from.npaths; i++)
                    if (g_m_from.p[i].id == hp.id && g_m_from.p[i].n >= 2) {
                        op = &g_m_from.p[i];
                        break;
                    }
                if (op) path_lerp(&hp, op, m);
            }
            is_cue = (hp.id == 0);
            ball_color(hp.id, &r, &g, &b);
            /* Predictive (stick not pulled): dimmer -- the assumed-power
             * path must not read as the real one. */
            a = tr->predictive ? 0.4f : 0.85f;
            g_nv = 0;
            w2p(hp.xy[0], hp.xy[1], &x0, &y0);
            for (int k = 1; k < hp.n; k++) {
                w2p(hp.xy[k*2], hp.xy[k*2+1], &x1, &y1);
                line_px(x0, y0, x1, y1, is_cue ? 3.0f : 2.0f);
                x0 = x1; y0 = y1;
            }
            flush(g_u_color, r, g, b, a);
            /* rest dot: where THIS ball stops.  A potted ball's path already
             * ends in the pocket, so its dot would read as "stops here".  The
             * cue keeps its own marker below (true rest position, absent on a
             * scratch). */
            if (!is_cue && hp.id >= 0 && hp.id < 16 &&
                !(tr->potted_mask & (1 << hp.id))) {
                float sx, sy;
                float rb = (float)(HUD_R_BALL * 0.45 * (g_aff[1] + g_aff[3]) *
                                   ((double)g_vp_w / 1600.0));
                w2p(hp.xy[(hp.n - 1) * 2], hp.xy[(hp.n - 1) * 2 + 1], &sx, &sy);
                g_nv = 0;
                ring_px(sx, sy, rb, 18, 2.0f);
                flush(g_u_color, r, g, b, a * 0.9f);
            }
        }
        /* cue-ball rest marker: where THIS aim leaves the cue ball */
        if (!tr->cue_potted) {
            float sx, sy;
            float rb = (float)(HUD_R_BALL * 0.5 * (g_aff[1] + g_aff[3]) *
                               ((double)g_vp_w / 1600.0));
            w2p(tr->cue_x, tr->cue_y, &sx, &sy);
            g_nv = 0;
            ring_px(sx, sy, rb, 24, 2.0f);
            flush(g_u_color, 0.2f, 0.9f, 1.0f, 0.8f);
        }
    }

    /* --- verdict candidates, all of them -------------------------------- */
    for (int ci = 0; ci < 3 && (hud_mode() & HUD_MODE_VERDICT); ci++) {
        const HTrace *ct;
        int latest;
        if (!g_cand_ok[ci]) continue;
        ct = &g_cand_tr[ci];
        latest = (ci == g_v_latest);
        for (int j = 0; j < ct->npaths; j++) {
            HPath hp = ct->p[j];
            float r, g, b, a, x0, y0, x1, y1;
            int is_cue;
            if (hp.n < 2) continue;
            is_cue = (hp.id == 0);
            /* older candidates stay readable: cue + target path only */
            if (!latest && !is_cue && hp.id != ct->target) continue;
            switch (ct->verdict) {
                case 1:  r = 0.3f; g = 1.0f; b = 0.4f; break; /* target potted */
                case 2:  r = 0.9f; g = 0.9f; b = 0.9f; break; /* other potted  */
                case 3:  r = 1.0f; g = 0.3f; b = 0.3f; break; /* scratch      */
                default: r = 1.0f; g = 0.8f; b = 0.2f; break; /* miss         */
            }
            a = latest ? 0.9f : 0.45f;
            g_nv = 0;
            w2p(hp.xy[0], hp.xy[1], &x0, &y0);
            for (int k = 1; k < hp.n; k++) {
                w2p(hp.xy[k*2], hp.xy[k*2+1], &x1, &y1);
                line_px(x0, y0, x1, y1, is_cue ? 3.0f : 2.0f);
                x0 = x1; y0 = y1;
            }
            flush(g_u_color, r, g, b, a);
        }
        if (latest) {
            double pxp, pyp; float sx, sy, d = 12.0f;
            float rr, gg, bb;
            pocket_xy(ct->pocket, &pxp, &pyp);
            w2p(pxp, pyp, &sx, &sy);
            switch (ct->verdict) {
                case 1:  rr = 0.3f; gg = 1.0f; bb = 0.4f; break;
                case 2:  rr = 0.9f; gg = 0.9f; bb = 0.9f; break;
                case 3:  rr = 1.0f; gg = 0.3f; bb = 0.3f; break;
                default: rr = 1.0f; gg = 0.8f; bb = 0.2f; break;
            }
            g_nv = 0;
            push_ndc(sx, sy - d); push_ndc(sx - d, sy); push_ndc(sx + d, sy);
            push_ndc(sx + d, sy); push_ndc(sx - d, sy); push_ndc(sx, sy + d);
            flush(g_u_color, rr, gg, bb, 0.95f);
            /* cue-ball rest for the recommended shot */
            if (!ct->cue_potted) {
                float cx3, cy3;
                float rb = (float)(HUD_R_BALL * 0.5 * (g_aff[1] + g_aff[3]) *
                                   ((double)g_vp_w / 1600.0));
                w2p(ct->cue_x, ct->cue_y, &cx3, &cy3);
                g_nv = 0;
                ring_px(cx3, cy3, rb, 24, 2.0f);
                flush(g_u_color, rr, gg, bb, 0.8f);
            }
            /* power gauge: a tick on the right edge at the raw that potted */
            if (ct->pot_raw >= 0.0f) {
                float gx = (float)g_vp_w - 24.0f;
                float y_top = (float)g_vp_h * 0.10f;
                float y_bot = (float)g_vp_h * 0.90f;
                float gy = y_bot + (y_top - y_bot) * ct->pot_raw;
                g_nv = 0;
                line_px(gx, y_top, gx, y_bot, 2.0f);
                flush(g_u_color, 1.0f, 1.0f, 1.0f, 0.25f);
                g_nv = 0;
                line_px(gx - 10.0f, gy, gx + 10.0f, gy, 4.0f);
                flush(g_u_color, rr, gg, bb, 0.95f);
            }
        }
    }

    {
        GLenum err = gl.GetError();
        if (err != GL_NO_ERROR) {
            g_errors++;
            hud_log("gl: error 0x%x (%d)", err, g_errors);
            if (g_errors >= 5) {
                g_state = -1;
                hud_hook_set_enabled(0);
                hud_log("gl: disabled after repeated errors");
            }
        } else {
            g_errors = 0;
        }
    }

    state_restore(&st);
}

/* Fixed marker at the table centre, independent of the game state: proves the
 * whole GL path (program, VBO, state save/restore) works before a rack exists. */
int hud_gl_selftest(void)
{
    HudSnap s;
    memset(&s, 0, sizeof(s));
    s.n = 2;
    s.have_gm = 1;
    s.cue_ok = 1;
    s.b[0].id = 0; s.b[0].state = 1; s.b[0].x = 0.0;   s.b[0].y = 0.0;
    s.b[1].id = 1; s.b[1].state = 1; s.b[1].x = 40.0;  s.b[1].y = 10.0;
    s.aim_rad = 0.0;
    draw_snap(&s, NULL, NULL);
    if (g_state == 1) {
        static int once;
        if (!once) {
            once = 1;
            hud_log("gl: selftest drawn vp=%dx%d err=%u", g_vp_w, g_vp_h,
                    gl.GetError ? (unsigned)gl.GetError() : 0);
        }
    }
    return 0;
}

int hud_gl_draw(const HudSnap *s, const HSol *sol, const HTrace *tr)
{
    if (g_state < 0) return -1;
    draw_snap(s, sol, tr);
    return 0;
}

void hud_gl_shutdown(void)
{
    g_state = -1;
    g_prog = 0;
    g_vbo = 0;
}
