// The look of the desktop app: black, white and polished steel.
//
// Included once, by delta-t-gui.c.  The style sheet below sets text, spacing
// and flat grounds.  Everything with a corner - windows, tiles, buttons,
// fields, menus - is painted here instead, because GTK's border-radius only
// knows circular arcs and these corners are continuous (see corner()).
//
// Steel is kept for what acts or is proven: the main buttons, a paired
// contact's seal, a switch that is on, data on the wire, the delta itself.
// Red marks faults and nothing else.

/* ---------------------------------------------------------------------
 * Style sheet
 * --------------------------------------------------------------------- */
/* Fixed-width text only where people compare characters: addresses,
 * identities, codes.  Pango falls through the list. */
#define MONO "\"Cascadia Mono\", \"JetBrains Mono\", Consolas, \"DejaVu Sans Mono\", monospace"

static const char *const app_css =
    "@define-color ground #000000;\n"
    "@define-color panel #0c0c0d;\n"
    "@define-color line #29292b;\n"
    "@define-color text #f5f5f5;\n"
    "@define-color dim #9c9da0;\n"
    "@define-color fault #ff6055;\n"
    "window, .background { background-color: @ground; color: @text; }\n"
    /* A window's own corners are cut in draw_window().  Not quite opaque, so
     * that GTK does not tell the compositor there is nothing behind them. */
    "window.csd { background-color: alpha(@ground, 0.99); border-radius: 0; }\n"
    "window.csd decoration, cornershade { border-radius: 24px; box-shadow: 0 6px 20px 2px alpha(black, 0.6); }\n"
    "window.solid-csd, window.solid-csd decoration, window.maximized decoration, window.tiled decoration,"
    "  window.fullscreen decoration { border-radius: 0; }\n"
    "window.solid-csd decoration { box-shadow: none; border: 1px solid #3a3a3d; margin: 0;"
    "  background-color: #161618; }\n"
    "window.popup, window.popup decoration, menu.background { background: transparent; box-shadow: none;"
    "  border: none; }\n"
    ".titlebar { border-radius: 0; }\n"
    "headerbar, headerbar:backdrop { background-color: @panel; border: none; border-bottom: 1px solid @line;"
    "  background-image: linear-gradient(to bottom, #222224, #0b0b0c); border-radius: 0; box-shadow: none;"
    "  min-height: 42px; padding: 0 8px 0 16px; }\n"
    "headerbar button.titlebutton { color: @dim; padding: 4px; min-width: 18px; min-height: 18px; }\n"
    "headerbar button.titlebutton:hover { color: @text; }\n"
    ".brand { font-weight: 800; font-size: 14px; }\n"
    /* the tab in use: light caught on its lower edge */
    "stackswitcher button { background: none; border: none; border-radius: 0; box-shadow: none;"
    "  color: @dim; font-weight: 600; padding: 0 13px; margin: 0; min-height: 41px; }\n"
    "stackswitcher button:hover { color: @text; }\n"
    "stackswitcher button:checked { color: @text; background-repeat: no-repeat; background-position: 50% 100%;"
    "  background-size: 100% 2px; background-image: linear-gradient(to right, alpha(white, 0), #8f9296 18%,"
    "  white 50%, #8f9296 82%, alpha(white, 0)); }\n"
    "stackswitcher button:backdrop { color: alpha(@dim, 0.8); }\n"
    "stackswitcher button:checked:backdrop { color: alpha(@text, 0.8); }\n"
    ".view-title, .h1 { font-size: 19px; font-weight: 700; }\n"
    ".person { font-size: 21px; font-weight: 700; }\n"
    ".muted { color: @dim; }\n"
    ".small { font-size: 11.5px; }\n"
    ".strong { font-weight: 600; }\n"
    ".mono, .code { font-family: " MONO "; }\n"
    ".mono { font-size: 12px; }\n"
    ".num { font-feature-settings: \"tnum\"; }\n"
    ".tile { padding: 15px 17px; }\n"
    ".tile-title { font-weight: 700; font-size: 13px; }\n"
    ".listframe { padding: 1px; }\n"
    ".dropzone { padding: 13px 15px; }\n"
    ".people { background: @panel; border-right: 1px solid @line; }\n"
    ".people row { padding: 7px 10px; margin: 1px 8px; }\n"
    ".people row:selected .muted { color: alpha(@text, 0.74); }\n"
    ".seal { min-width: 11px; min-height: 11px; }\n"
    ".count { font-weight: 700; font-size: 11.5px; }\n"
    ".badge { padding: 0 6px; font-size: 11px; font-weight: 700; }\n"
    ".state { font-weight: 800; font-size: 14px; color: @dim; }\n"
    ".state.on { color: @text; }\n"
    "button { background: none; border: 1px solid transparent; border-radius: 0; box-shadow: none; outline: none;"
    "  color: @text; padding: 4px 13px; min-height: 20px; text-shadow: none; -gtk-icon-shadow: none; }\n"
    "button:disabled { color: alpha(@text, 0.3); }\n"
    "button.suggested-action { color: #0a0a0b; font-weight: 700; padding: 4px 18px; }\n"
    "button.suggested-action:disabled { color: alpha(@text, 0.36); }\n"
    "button.destructive-action { color: @fault; }\n"
    "button.flat { color: @dim; }\n"
    "button.flat:hover, button.flat:checked { color: @text; }\n"
    "button.flat:disabled { color: alpha(@dim, 0.4); }\n"
    "button.small { padding: 0 9px; min-height: 18px; font-size: 11.5px; }\n"
    "combobox button { padding: 3px 11px; min-height: 22px; }\n"
    "entry, spinbutton { background: none; color: @text; border: 1px solid transparent; border-radius: 0;"
    "  box-shadow: none; outline: none; caret-color: @text; }\n"
    "entry { padding: 3px 11px; min-height: 26px; }\n"
    "entry:disabled, spinbutton:disabled { color: alpha(@text, 0.36); }\n"
    "spinbutton entry { border: none; background: none; min-width: 56px; }\n"
    "spinbutton button { border: none; background: none; color: @dim; }\n"
    "spinbutton button:hover { color: @text; }\n"
    "spinbutton button:disabled { color: alpha(@dim, 0.4); }\n"
    "selection, entry selection, label selection { background: alpha(white, 0.28); color: white; }\n"
    "menu, .menu, .context-menu { background: none; border: none; box-shadow: none; padding: 6px; }\n"
    "menuitem { background: none; padding: 6px 12px; color: @text; }\n"
    "menuitem:hover { background: none; color: @text; }\n"
    ".dialog-action-box { padding: 2px 16px 16px; }\n"
    "messagedialog .titlebar { background: @ground; border: none; box-shadow: none; }\n"
    "messagedialog .dialog-action-area button { margin: 0 4px; }\n"
    /* the file chooser */
    "placessidebar, placessidebar list { background: @panel; }\n"
    "placessidebar row:hover { background: alpha(white, 0.06); }\n"
    "placessidebar row:selected { background: alpha(white, 0.14); }\n"
    "treeview.view { background-color: @ground; color: @text; }\n"
    "treeview.view:selected { background-color: alpha(white, 0.18); color: white; }\n"
    "treeview.view header button { padding: 2px 8px; background: @panel; color: @dim; border: none;"
    "  border-right: 1px solid @line; border-bottom: 1px solid @line; }\n"
    "tooltip, tooltip.background { background: transparent; padding: 1px; color: @text; border: none; box-shadow: none; }\n"
    "tooltip decoration { background: transparent; box-shadow: none; }\n"
    /* the switch's track is painted; its knob is a turned disc */
    "switch { background: none; border: none; box-shadow: none; outline: none; min-width: 36px;"
    "  min-height: 20px; }\n"
    "switch slider { border: none; border-radius: 50%; min-width: 14px; min-height: 14px; margin: 3px;"
    "  box-shadow: 0 1px 2px alpha(black, 0.6); background-color: #b9bcc0;"
    "  background-image: linear-gradient(135deg, white, #94979b 55%, #e4e5e7); }\n"
    "switch:checked slider { background-color: #111112;"
    "  background-image: linear-gradient(135deg, #47484b, #0b0b0c 60%, #232426); }\n"
    "switch:disabled slider { background-color: #4a4b4d; background-image: none; box-shadow: none; }\n"
    "switch:checked:disabled slider { background-color: #161617; }\n"
    "progressbar.wire trough { background: transparent; border: none; border-radius: 0; min-height: 2px; }\n"
    "progressbar.wire progress { background-color: white; border: none; border-radius: 0; min-height: 2px;"
    "  background-image: linear-gradient(to right, #55585c, #c6c9cd 70%, white); }\n"
    ".footer { background-color: @panel; background-image: linear-gradient(to bottom, #18181a, #09090a);"
    "  border-top: 1px solid @line; }\n"
    ".footer-row { padding: 5px 10px 5px 16px; }\n"
    ".details-pane { border-top: 1px solid @line; }\n"
    ".details, .details text { background: #050505; color: #b3b4b7; font-family: " MONO "; font-size: 11px; }\n"
    ".bigcode { font-family: " MONO "; font-size: 22px; font-weight: 700; }\n"
    "list, list row, list row:hover, list row:selected { background: transparent; color: @text;"
    "  outline: none; }\n"
    "list.rows row { padding: 8px 14px; border-bottom: 1px solid alpha(white, 0.07); }\n"
    "list.rows row:hover { background: alpha(white, 0.03); }\n"
    ".tag { font-size: 11px; font-weight: 700; color: @fault; }\n"
    ".error { color: @fault; }\n"
    ".ok { color: @text; }\n"
    "scrollbar { background: transparent; border: none; }\n"
    "scrollbar slider { background: alpha(white, 0.22); border: none; border-radius: 6px; min-width: 5px;"
    "  min-height: 24px; }\n"
    "scrollbar slider:hover { background: alpha(white, 0.5); }\n"
    "separator { background: @line; min-height: 1px; min-width: 1px; }\n";

/* ---------------------------------------------------------------------
 * Geometry
 * --------------------------------------------------------------------- */
/* A corner that is continuous in curvature.  A circular arc meets a straight
 * edge with a jump: no curvature, then suddenly 1/r.  This is a quarter of a
 * superellipse |x|^n + |y|^n = 1, whose curvature is zero where it leaves
 * the edge, rises to the diagonal and falls to zero again.  With n = 3.26
 * over a length of 1.53 r it cuts the diagonal exactly where a circle of
 * radius r would, so it reads as "radius r" without the joint. */
#define CORNER_N 3.26
#define CORNER_LEN 1.53
#define CORNER_STEPS 24

/* From p + u to p + v around the corner p; u and v point along the edges and
 * need not be perpendicular (the delta's are not). */
static void corner(cairo_t *cr, double px, double py, double ux, double uy, double vx, double vy, double n)
{
    for (int i = 0; i <= CORNER_STEPS; i++) {
        double t = G_PI / 2 * i / CORNER_STEPS, s = sin(t), c = i == CORNER_STEPS ? 0 : cos(t);
        double d = pow(pow(s, n) + pow(c, n), 1 / n), a = 1 - s / d, b = 1 - c / d;
        cairo_line_to(cr, px + a * ux + b * vx, py + a * uy + b * vy);
    }
}

static void smooth_rect(cairo_t *cr, double x, double y, double w, double h, double r)
{
    r = CLAMP(r, 0.01, MIN(w, h) / 2);
    double a = MIN(CORNER_LEN * r, w / 2), b = MIN(CORNER_LEN * r, h / 2);
    /* where a side is too short for the full length (a switch is all corner),
     * a lower n still cuts the diagonal where radius r does */
    double n = G_LN2 / -log(1 - (1 - G_SQRT2 / 2) * r / sqrt(a * b));
    cairo_new_sub_path(cr);
    corner(cr, x, y, 0, b, a, 0, n);
    corner(cr, x + w, y, -a, 0, 0, b, n);
    corner(cr, x + w, y + h, 0, -b, -a, 0, n);
    corner(cr, x, y + h, a, 0, 0, -b, n);
    cairo_close_path(cr);
}

/* The delta, on a 256 grid: every outline is the same triangle scaled about
 * its incentre, so the bands between them are even all round. */
static const double delta_at[2] = { 128, 144.5 };
static const double delta_v[3][2] = { { 0, -86.5 }, { 70, 41.5 }, { -70, 41.5 } };
#define DELTA_OUT 1.241 /* the ring's outer edge */
#define DELTA_MID 1.0   /* its ridge */
#define DELTA_IN 0.759  /* its inner edge */
#define DELTA_CORE 0.42 /* the solid delta inside */

static void delta_path(cairo_t *cr, double s, double e)
{
    cairo_new_sub_path(cr);
    for (int i = 0; i < 3; i++) {
        const double *p = delta_v[i], *a = delta_v[(i + 2) % 3], *b = delta_v[(i + 1) % 3];
        double la = hypot(a[0] - p[0], a[1] - p[1]), lb = hypot(b[0] - p[0], b[1] - p[1]);
        corner(cr, delta_at[0] + p[0] * s, delta_at[1] + p[1] * s, (a[0] - p[0]) / la * e, (a[1] - p[1]) / la * e,
               (b[0] - p[0]) / lb * e, (b[1] - p[1]) / lb * e, CORNER_N);
    }
    cairo_close_path(cr);
}

/* ---------------------------------------------------------------------
 * Steel
 * --------------------------------------------------------------------- */
/* Polished metal is a picture of what it reflects: a bright sky, a hard
 * horizon, a lit floor.  Hence gradients with a step in the middle. */
typedef struct {
    double at, grey;
} stop_t;

static const stop_t CHROME[] = { { 0, 1 }, { 0.44, 0.87 }, { 0.5, 0.72 }, { 0.58, 0.77 }, { 1, 0.98 } };
static const stop_t CHROME_LIT[] = { { 0, 0.93 }, { 0.44, 0.8 }, { 0.5, 0.66 }, { 0.58, 0.71 }, { 1, 0.92 } };
static const stop_t CHROME_DOWN[] = { { 0, 0.6 }, { 0.5, 0.7 }, { 1, 0.84 } };
static const stop_t GUNMETAL[] = { { 0, 0.215 }, { 0.48, 0.15 }, { 0.52, 0.118 }, { 1, 0.15 } };
static const stop_t GUNMETAL_LIT[] = { { 0, 0.27 }, { 0.48, 0.195 }, { 0.52, 0.16 }, { 1, 0.2 } };
static const stop_t GUNMETAL_DOWN[] = { { 0, 0.075 }, { 1, 0.14 } };
static const stop_t PANEL[] = { { 0, 0.078 }, { 0.5, 0.05 }, { 1, 0.04 } };
static const stop_t RECESS[] = { { 0, 0.012 }, { 1, 0.035 } };
static const stop_t MENU[] = { { 0, 0.13 }, { 1, 0.085 } };

/* Steel's grey: a trace of blue in the brighter tones; black stays black. */
static void grey_rgb(double v, double *r, double *g, double *b)
{
    v = CLAMP(v, 0, 1);
    double t = 0.06 * MAX(0, v - 0.3) * (1 - v);
    *r = v - t;
    *g = v;
    *b = v + t;
}

static void set_grey(cairo_t *cr, double v, double a)
{
    double r, g, b;
    grey_rgb(v, &r, &g, &b);
    cairo_set_source_rgba(cr, r, g, b, a);
}

static void set_fault(cairo_t *cr, double a)
{
    cairo_set_source_rgba(cr, 1, 0.376, 0.333, a); /* @fault */
}

static void set_steel(cairo_t *cr, double y0, double y1, const stop_t *s, size_t n)
{
    cairo_pattern_t *p = cairo_pattern_create_linear(0, y0, 0, y1);
    for (size_t i = 0; i < n; i++) {
        double r, g, b;
        grey_rgb(s[i].grey, &r, &g, &b);
        cairo_pattern_add_color_stop_rgb(p, s[i].at, r, g, b);
    }
    cairo_set_source(cr, p);
    cairo_pattern_destroy(p);
}
#define SET_STEEL(cr, y0, y1, s) set_steel(cr, y0, y1, s, G_N_ELEMENTS(s))

/* The edge of a plate catches the light at the top left and, fainter, at the
 * bottom right. */
static void rim(cairo_t *cr, double x, double y, double w, double h, double r, double lit, double low)
{
    double d = MIN(w, h);
    cairo_pattern_t *p = cairo_pattern_create_linear(x, y, x + MIN(w, d * 1.6), y + h);
    cairo_pattern_add_color_stop_rgba(p, 0, 1, 1, 1, lit);
    cairo_pattern_add_color_stop_rgba(p, 0.4, 1, 1, 1, low);
    cairo_pattern_add_color_stop_rgba(p, 0.75, 1, 1, 1, low);
    cairo_pattern_add_color_stop_rgba(p, 1, 1, 1, 1, (lit + low) / 2);
    smooth_rect(cr, x + 0.5, y + 0.5, w - 1, h - 1, r - 0.5);
    cairo_set_source(cr, p);
    cairo_set_line_width(cr, 1);
    cairo_stroke(cr);
    cairo_pattern_destroy(p);
}

/* How a facet of the delta, facing (nx, ny), takes light from the top left. */
static double facet_grey(double nx, double ny, double mid, double range)
{
    return mid + range * (-0.6 * nx - 0.8 * ny);
}

/* One side of a triangular band between the scales a and b. */
static void facet(cairo_t *cr, int side, double a, double b, double grey, double streak)
{
    const double *p = delta_v[side], *q = delta_v[(side + 1) % 3], ox = delta_at[0], oy = delta_at[1];
    cairo_pattern_t *g = cairo_pattern_create_linear(ox + p[0] * a, oy + p[1] * a, ox + q[0] * a, oy + q[1] * a);
    static const stop_t run[] = { { 0, 0.5 }, { 0.3, -0.5 }, { 0.5, 1 }, { 0.58, -0.2 }, { 1, -1 } };
    for (size_t i = 0; i < G_N_ELEMENTS(run); i++) {
        double r, gr, bl;
        grey_rgb(grey + run[i].grey * streak, &r, &gr, &bl);
        cairo_pattern_add_color_stop_rgb(g, run[i].at, r, gr, bl);
    }
    cairo_move_to(cr, ox + p[0] * a, oy + p[1] * a);
    cairo_line_to(cr, ox + q[0] * a, oy + q[1] * a);
    cairo_line_to(cr, ox + q[0] * b, oy + q[1] * b);
    cairo_line_to(cr, ox + p[0] * b, oy + p[1] * b);
    cairo_close_path(cr);
    cairo_set_source(cr, g);
    cairo_fill(cr);
    cairo_pattern_destroy(g);
}

/* The outline of the whole mark (even-odd: the ring, then the core). */
static void delta_outline(cairo_t *cr)
{
    delta_path(cr, DELTA_OUT, 32);
    delta_path(cr, DELTA_IN, 14);
    delta_path(cr, DELTA_CORE, 7);
}

/* The delta in polished steel, on a 256 grid: a bevelled ring around a
 * pyramid.  Small, the bevel is finer than a pixel: flat sides instead. */
static void draw_delta(cairo_t *cr, bool fine)
{
    cairo_save(cr);
    cairo_set_fill_rule(cr, CAIRO_FILL_RULE_EVEN_ODD);
    delta_outline(cr);
    cairo_clip(cr);
    cairo_set_fill_rule(cr, CAIRO_FILL_RULE_WINDING);
    set_grey(cr, 0.6, 1);
    cairo_paint(cr);
    for (int i = 0; i < 3; i++) {
        const double *p = delta_v[i], *q = delta_v[(i + 1) % 3];
        double l = hypot(q[0] - p[0], q[1] - p[1]), nx = (q[1] - p[1]) / l, ny = -(q[0] - p[0]) / l;
        if (fine) {
            facet(cr, i, DELTA_OUT + 0.1, DELTA_MID, facet_grey(nx, ny, 0.6, 0.38), 0.1);
            facet(cr, i, DELTA_MID, DELTA_IN - 0.1, facet_grey(-nx, -ny, 0.56, 0.34), 0.1);
        } else {
            facet(cr, i, DELTA_OUT + 0.1, DELTA_IN - 0.1, facet_grey(nx, ny, 0.8, 0.22), 0.06);
        }
    }
    for (int i = 0; i < 3; i++) {
        const double *p = delta_v[i], *q = delta_v[(i + 1) % 3];
        double l = hypot(q[0] - p[0], q[1] - p[1]), nx = (q[1] - p[1]) / l, ny = -(q[0] - p[0]) / l;
        facet(cr, i, DELTA_CORE + 0.1, 0, fine ? facet_grey(nx, ny, 0.64, 0.36) : 0.94, fine ? 0.06 : 0);
    }
    cairo_restore(cr);
}

/* tile: on the app icon's plate, as in packaging/icons/delta-t.svg. */
static void draw_logo(cairo_t *cr, double size, bool tile)
{
    cairo_save(cr);
    cairo_scale(cr, size / 256.0, size / 256.0);
    if (tile) {
        static const stop_t plate[] = { { 0, 0.24 }, { 0.5, 0.09 }, { 1, 0.02 } };
        smooth_rect(cr, 8, 8, 240, 240, 56);
        SET_STEEL(cr, 8, 248, plate);
        cairo_fill(cr);
        cairo_save(cr);
        double lw = MAX(2.5, 256 / size); /* at least a pixel */
        cairo_translate(cr, 8, 8);
        cairo_scale(cr, lw, lw);
        rim(cr, 0, 0, 240 / lw, 240 / lw, 56 / lw, 0.75, 0.14);
        cairo_restore(cr);
    } else { /* no plate: use the room */
        cairo_translate(cr, 128, 128);
        cairo_scale(cr, 1.38, 1.38);
        cairo_translate(cr, -128, -119);
    }
    draw_delta(cr, size >= 40);
    cairo_restore(cr);
}

static GdkPixbuf *logo_pixbuf(int size)
{
    cairo_surface_t *s = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, size, size);
    cairo_t *cr = cairo_create(s);
    draw_logo(cr, size, true);
    cairo_destroy(cr);
    GdkPixbuf *pb = gdk_pixbuf_get_from_surface(s, 0, 0, size, size);
    cairo_surface_destroy(s);
    return pb;
}

static gboolean on_mark_draw(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    draw_logo(cr, gtk_widget_get_allocated_width(w), false);
    return FALSE;
}

/* ---------------------------------------------------------------------
 * Painting widgets.  Each handler runs before GTK's own drawing, which then
 * adds the text and the children (the style sheet leaves it nothing else).
 * --------------------------------------------------------------------- */
/* The pointer is the lamp: steel brightens under it. */
typedef struct {
    double x, y;
} lamp_t;

typedef struct {
    double x, y, w, h;
} box_t;

static bool has_class(GtkWidget *w, const char *c)
{
    return gtk_style_context_has_class(gtk_widget_get_style_context(w), c);
}

/* The widget's own box: its allocation less the style sheet's margin. */
static box_t box_of(GtkWidget *w)
{
    GtkBorder m;
    gtk_style_context_get_margin(gtk_widget_get_style_context(w), gtk_widget_get_state_flags(w), &m);
    box_t b = { m.left, m.top, gtk_widget_get_allocated_width(w) - m.left - m.right,
                gtk_widget_get_allocated_height(w) - m.top - m.bottom };
    return b;
}

/* A class that only the painting below looks at. */
static void paint_class(GtkWidget *w, const char *c, bool on)
{
    GtkStyleContext *sc = gtk_widget_get_style_context(w);
    if (on == gtk_style_context_has_class(sc, c)) return;
    if (on) gtk_style_context_add_class(sc, c);
    else gtk_style_context_remove_class(sc, c);
    gtk_widget_queue_draw(w);
}

static void focus_ring(cairo_t *cr, box_t b, double r, bool on_chrome)
{
    smooth_rect(cr, b.x + 2.5, b.y + 2.5, b.w - 5, b.h - 5, r - 2.5);
    set_grey(cr, on_chrome ? 0 : 1, on_chrome ? 0.85 : 0.95);
    cairo_set_line_width(cr, 1.5);
    cairo_stroke(cr);
}

static gboolean draw_button(GtkWidget *w, cairo_t *cr, gpointer d)
{
    const lamp_t *lamp = d;
    GtkStateFlags s = gtk_widget_get_state_flags(w);
    box_t b = box_of(w);
    bool off = s & GTK_STATE_FLAG_INSENSITIVE, down = s & GTK_STATE_FLAG_ACTIVE;
    bool over = !off && (s & GTK_STATE_FLAG_PRELIGHT), in = s & GTK_STATE_FLAG_CHECKED;
    bool chrome = has_class(w, "suggested-action") && !off, danger = has_class(w, "destructive-action");
    bool flat = has_class(w, "flat") || has_class(w, "titlebutton");
    double r = has_class(w, "small") ? 6 : 8.5;
    if (b.w < 4 || b.h < 4) return FALSE;

    if (flat) {
        if (over || in) {
            smooth_rect(cr, b.x, b.y, b.w, b.h, r);
            set_grey(cr, 1, down ? 0.05 : in ? 0.13 : 0.09);
            cairo_fill(cr);
        }
    } else {
        smooth_rect(cr, b.x, b.y, b.w, b.h, r);
        if (chrome && down) SET_STEEL(cr, b.y, b.y + b.h, CHROME_DOWN);
        else if (chrome && over) SET_STEEL(cr, b.y, b.y + b.h, CHROME_LIT);
        else if (chrome) SET_STEEL(cr, b.y, b.y + b.h, CHROME);
        else if (down || in) SET_STEEL(cr, b.y, b.y + b.h, GUNMETAL_DOWN);
        else if (over) SET_STEEL(cr, b.y, b.y + b.h, GUNMETAL_LIT);
        else SET_STEEL(cr, b.y, b.y + b.h, GUNMETAL);
        if (off) cairo_push_group(cr);
        cairo_fill(cr);
        if (over && !down) { /* the glint under the pointer */
            cairo_pattern_t *g = cairo_pattern_create_radial(lamp->x, b.y, 0, lamp->x, b.y, 64);
            cairo_pattern_add_color_stop_rgba(g, 0, 1, 1, 1, chrome ? 1 : 0.34);
            cairo_pattern_add_color_stop_rgba(g, 0.4, 1, 1, 1, chrome ? 0.6 : 0.12);
            cairo_pattern_add_color_stop_rgba(g, 1, 1, 1, 1, 0);
            smooth_rect(cr, b.x, b.y, b.w, b.h, r);
            cairo_set_source(cr, g);
            cairo_fill(cr);
            cairo_pattern_destroy(g);
        }
        if (danger) {
            smooth_rect(cr, b.x + 0.5, b.y + 0.5, b.w - 1, b.h - 1, r - 0.5);
            set_fault(cr, over ? 0.85 : 0.5);
            cairo_set_line_width(cr, 1);
            cairo_stroke(cr);
        } else {
            rim(cr, b.x, b.y, b.w, b.h, r, chrome ? 1 : 0.36, chrome ? 0.5 : 0.1);
        }
        if (off) {
            cairo_pop_group_to_source(cr);
            cairo_paint_with_alpha(cr, 0.5);
        }
    }
    if (gtk_widget_has_visible_focus(w)) focus_ring(cr, b, r, chrome);
    return FALSE;
}

static gboolean on_lamp(GtkWidget *w, GdkEventMotion *e, gpointer d)
{
    lamp_t *lamp = d;
    lamp->x = e->x;
    lamp->y = e->y;
    gtk_widget_queue_draw(w);
    return FALSE;
}

/* A field is cut into the plate: dark, lit along its lower lip. */
static gboolean draw_entry(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    GtkStateFlags s = gtk_widget_get_state_flags(w);
    box_t b = box_of(w);
    const double r = 8.5;
    bool off = s & GTK_STATE_FLAG_INSENSITIVE;
    smooth_rect(cr, b.x, b.y, b.w, b.h, r);
    SET_STEEL(cr, b.y, b.y + b.h, RECESS);
    cairo_fill(cr);
    smooth_rect(cr, b.x + 0.5, b.y + 0.5, b.w - 1, b.h - 1, r - 0.5);
    if (s & GTK_STATE_FLAG_FOCUSED) {
        set_grey(cr, 1, 0.92);
        cairo_set_line_width(cr, 1.5);
    } else {
        cairo_pattern_t *p = cairo_pattern_create_linear(0, b.y, 0, b.y + b.h);
        cairo_pattern_add_color_stop_rgba(p, 0, 1, 1, 1, off ? 0.06 : 0.13);
        cairo_pattern_add_color_stop_rgba(p, 1, 1, 1, 1, off ? 0.1 : 0.32);
        cairo_set_source(cr, p);
        cairo_pattern_destroy(p);
        cairo_set_line_width(cr, 1);
    }
    cairo_stroke(cr);
    return FALSE;
}

static gboolean draw_switch(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    GtkStateFlags s = gtk_widget_get_state_flags(w);
    box_t b = box_of(w);
    bool on = gtk_switch_get_active(GTK_SWITCH(w)), off = s & GTK_STATE_FLAG_INSENSITIVE;
    smooth_rect(cr, b.x, b.y, b.w, b.h, b.h / 2);
    if (on && !off) SET_STEEL(cr, b.y, b.y + b.h, CHROME);
    else if (on) set_grey(cr, 0.3, 1);
    else SET_STEEL(cr, b.y, b.y + b.h, GUNMETAL_DOWN);
    cairo_fill(cr);
    if (on && !off) rim(cr, b.x, b.y, b.w, b.h, b.h / 2, 1, 0.5);
    else rim(cr, b.x, b.y, b.w, b.h, b.h / 2, 0.2, 0.24);
    if (gtk_widget_has_visible_focus(w)) focus_ring(cr, b, b.h / 2, on);
    return FALSE;
}

#define TILE_R 15

static gboolean draw_tile(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    box_t b = box_of(w);
    smooth_rect(cr, b.x, b.y, b.w, b.h, TILE_R);
    SET_STEEL(cr, b.y, b.y + b.h, PANEL);
    cairo_fill_preserve(cr);
    cairo_pattern_t *g = cairo_pattern_create_radial(b.x + 40, b.y - 30, 0, b.x + 40, b.y - 30, 300);
    cairo_pattern_add_color_stop_rgba(g, 0, 1, 1, 1, 0.1); /* black lacquer: a soft light in it */
    cairo_pattern_add_color_stop_rgba(g, 0.45, 1, 1, 1, 0.035);
    cairo_pattern_add_color_stop_rgba(g, 1, 1, 1, 1, 0);
    cairo_set_source(cr, g);
    cairo_fill(cr);
    cairo_pattern_destroy(g);
    if (has_class(w, "tile")) rim(cr, b.x, b.y, b.w, b.h, TILE_R, 0.42, 0.11);
    return FALSE;
}

/* A framed list scrolls right to its edge: its corners are cut and its rim
 * drawn after the rows. */
static gboolean draw_frame(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    box_t b = box_of(w);
    cairo_set_fill_rule(cr, CAIRO_FILL_RULE_EVEN_ODD);
    cairo_rectangle(cr, b.x, b.y, b.w, b.h);
    smooth_rect(cr, b.x, b.y, b.w, b.h, TILE_R);
    set_grey(cr, 0, 1); /* @ground */
    cairo_fill(cr);
    rim(cr, b.x, b.y, b.w, b.h, TILE_R, 0.42, 0.11);
    return FALSE;
}

static gboolean draw_dropzone(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    box_t b = box_of(w);
    const double r = 11, dash[] = { 4, 4 };
    bool over = has_class(w, "hover");
    smooth_rect(cr, b.x, b.y, b.w, b.h, r);
    if (over) set_grey(cr, 1, 0.1);
    else SET_STEEL(cr, b.y, b.y + b.h, RECESS);
    cairo_fill(cr);
    smooth_rect(cr, b.x + 0.5, b.y + 0.5, b.w - 1, b.h - 1, r - 0.5);
    set_grey(cr, 1, over ? 0.95 : 0.36);
    cairo_set_line_width(cr, over ? 1.5 : 1);
    if (!over) cairo_set_dash(cr, dash, 2, 0);
    cairo_stroke(cr);
    return FALSE;
}

/* Paired: a steel seal.  A stored address: its outline.  Neither: dashes. */
static gboolean draw_seal(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    box_t b = box_of(w);
    double n = MIN(b.w, b.h), x = b.x + (b.w - n) / 2, y = b.y + (b.h - n) / 2;
    bool code = has_class(w, "code");
    if (code || has_class(w, "open")) {
        const double dash[] = { 2.2, 2 };
        smooth_rect(cr, x + 1, y + 1, n - 2, n - 2, 3);
        set_grey(cr, 0.62, 1);
        cairo_set_line_width(cr, 1.3);
        if (code) cairo_set_dash(cr, dash, 2, 0);
        cairo_stroke(cr);
    } else {
        smooth_rect(cr, x, y, n, n, 3.4);
        SET_STEEL(cr, y, y + n, CHROME);
        cairo_fill(cr);
    }
    return FALSE;
}

/* A person in the column. */
static gboolean draw_person_row(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    GtkStateFlags s = gtk_widget_get_state_flags(w);
    box_t b = box_of(w);
    const double r = 10;
    if (s & GTK_STATE_FLAG_SELECTED) {
        smooth_rect(cr, b.x, b.y, b.w, b.h, r);
        SET_STEEL(cr, b.y, b.y + b.h, GUNMETAL);
        cairo_fill(cr);
        rim(cr, b.x, b.y, b.w, b.h, r, 0.4, 0.1);
    } else if (s & GTK_STATE_FLAG_PRELIGHT) {
        smooth_rect(cr, b.x, b.y, b.w, b.h, r);
        set_grey(cr, 1, 0.06);
        cairo_fill(cr);
    }
    if (gtk_widget_has_visible_focus(w)) focus_ring(cr, b, r, false);
    return FALSE;
}

/* A word set apart: a small plate. */
static gboolean draw_badge(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    box_t b = box_of(w);
    smooth_rect(cr, b.x, b.y, b.w, b.h, 5);
    SET_STEEL(cr, b.y, b.y + b.h, GUNMETAL_LIT);
    cairo_fill(cr);
    rim(cr, b.x, b.y, b.w, b.h, 5, 0.42, 0.12);
    return FALSE;
}

static gboolean draw_menuitem(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    if (!(gtk_widget_get_state_flags(w) & GTK_STATE_FLAG_PRELIGHT)) return FALSE;
    box_t b = box_of(w);
    smooth_rect(cr, b.x, b.y, b.w, b.h, 7);
    set_grey(cr, 1, 0.13);
    cairo_fill(cr);
    return FALSE;
}

/* Menus and tooltips: small plates of their own. */
static gboolean draw_popup(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    box_t b = box_of(w);
    bool see_through = gdk_screen_is_composited(gtk_widget_get_screen(w));
    double r = !see_through ? 0 : GTK_IS_MENU(w) ? 11 : 8;
    smooth_rect(cr, b.x, b.y, b.w, b.h, r);
    SET_STEEL(cr, b.y, b.y + b.h, MENU);
    cairo_fill(cr);
    rim(cr, b.x, b.y, b.w, b.h, r, 0.45, 0.14);
    return FALSE;
}

static void add_child_box(GtkWidget *c, gpointer d)
{
    GdkRectangle a, *u = d;
    if (!gtk_widget_get_visible(c) || GTK_IS_POPOVER(c)) return;
    gtk_widget_get_allocation(c, &a);
    if (u->width) gdk_rectangle_union(u, &a, u);
    else *u = a;
}

/* The shadow of a window of that size, as the style sheet casts it. */
static void window_shadow(cairo_t *cr, const GdkRectangle *b)
{
    static GtkStyleContext *shade;
    if (!shade) {
        GtkWidgetPath *p = gtk_widget_path_new();
        gtk_widget_path_append_type(p, G_TYPE_NONE);
        gtk_widget_path_iter_set_object_name(p, -1, "cornershade");
        shade = gtk_style_context_new();
        gtk_style_context_set_path(shade, p);
        gtk_widget_path_unref(p);
    }
    gtk_render_background(shade, cr, b->x, b->y, b->width, b->height);
}

/* A window that draws its own frame: cut the corners off everything in it,
 * put the shadow back where they were, and run a rim around it. */
static gboolean draw_window(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    GdkWindow *gw = gtk_widget_get_window(w);
    if (!gw || !has_class(w, "csd") || has_class(w, "solid-csd")) return FALSE;
    if (gdk_window_get_state(gw) & (GDK_WINDOW_STATE_MAXIMIZED | GDK_WINDOW_STATE_FULLSCREEN | GDK_WINDOW_STATE_TILED))
        return FALSE;
    GdkRectangle b = { 0, 0, 0, 0 };
    gtk_container_forall(GTK_CONTAINER(w), add_child_box, &b);
    const double r = 15.5;
    const int cut = 25; /* a little over the corner's length */
    if (b.width < 2 * cut || b.height < 2 * cut) return FALSE;
    for (int i = 0; i < 4; i++) {
        cairo_save(cr);
        cairo_rectangle(cr, i & 1 ? b.x + b.width - cut : b.x, i & 2 ? b.y + b.height - cut : b.y, cut, cut);
        cairo_clip(cr);
        cairo_push_group(cr);
        window_shadow(cr, &b);
        cairo_pattern_t *shadow = cairo_pop_group(cr);
        cairo_set_fill_rule(cr, CAIRO_FILL_RULE_EVEN_ODD);
        cairo_rectangle(cr, b.x, b.y, b.width, b.height);
        smooth_rect(cr, b.x, b.y, b.width, b.height, r);
        cairo_set_operator(cr, CAIRO_OPERATOR_DEST_OUT);
        cairo_fill_preserve(cr);
        cairo_set_operator(cr, CAIRO_OPERATOR_DEST_OVER);
        cairo_set_source(cr, shadow);
        cairo_fill(cr);
        cairo_pattern_destroy(shadow);
        cairo_restore(cr);
    }
    cairo_save(cr);
    smooth_rect(cr, b.x, b.y, b.width, b.height, r);
    cairo_set_operator(cr, CAIRO_OPERATOR_DEST_OVER); /* the last percent: see window.csd */
    set_grey(cr, 0, 1);
    cairo_fill(cr);
    cairo_restore(cr);
    rim(cr, b.x, b.y, b.width, b.height, r, 0.55, 0.2);
    return FALSE;
}

/* GTK repaints a widget when its style changes; here states change only what
 * is painted. */
static void on_state(GtkWidget *w, GtkStateFlags old, gpointer d)
{
    (void)old;
    (void)d;
    gtk_widget_queue_draw(w);
}

static void skin(GtkWidget *w)
{
    static GQuark done;
    if (!done) done = g_quark_from_static_string("delta-t-skin");
    if (g_object_get_qdata(G_OBJECT(w), done)) return;
    GCallback before = NULL, after = NULL;
    lamp_t *lamp = NULL;
    if (GTK_IS_BUTTON(w)) {
        GtkWidget *in = gtk_widget_get_parent(w);
        if (GTK_IS_CHECK_BUTTON(w) || GTK_IS_STACK_SWITCHER(in) || GTK_IS_TREE_VIEW(in)) return;
        before = G_CALLBACK(draw_button);
        lamp = g_new0(lamp_t, 1);
        gtk_widget_add_events(w, GDK_POINTER_MOTION_MASK);
        g_signal_connect(w, "motion-notify-event", G_CALLBACK(on_lamp), lamp);
    } else if (GTK_IS_ENTRY(w)) {
        before = G_CALLBACK(draw_entry);
    } else if (GTK_IS_SWITCH(w)) {
        before = G_CALLBACK(draw_switch);
    } else if (GTK_IS_LIST_BOX_ROW(w)) {
        if (has_class(w, "person-row")) before = G_CALLBACK(draw_person_row);
    } else if (GTK_IS_MENU(w) || !g_strcmp0(G_OBJECT_TYPE_NAME(w), "GtkTooltipWindow")) {
        before = G_CALLBACK(draw_popup);
    } else if (GTK_IS_MENU_ITEM(w)) {
        before = G_CALLBACK(draw_menuitem);
    } else if (GTK_IS_WINDOW(w)) {
        if (gtk_window_get_window_type(GTK_WINDOW(w)) != GTK_WINDOW_TOPLEVEL) return;
        after = G_CALLBACK(draw_window);
        g_signal_connect_swapped(w, "notify::focus-visible", G_CALLBACK(gtk_widget_queue_draw), w);
    } else if (GTK_IS_LABEL(w)) {
        if (has_class(w, "badge")) before = G_CALLBACK(draw_badge);
    } else if (GTK_IS_BOX(w)) {
        if (has_class(w, "tile")) before = G_CALLBACK(draw_tile);
        else if (has_class(w, "listframe")) before = G_CALLBACK(draw_tile), after = G_CALLBACK(draw_frame);
        else if (has_class(w, "dropzone")) before = G_CALLBACK(draw_dropzone);
        else if (has_class(w, "seal")) before = G_CALLBACK(draw_seal);
    }
    if (!before && !after) return;
    if (before) {
        g_signal_connect(w, "draw", before, lamp);
        g_signal_connect(w, "state-flags-changed", G_CALLBACK(on_state), NULL);
    }
    if (after) g_signal_connect_after(w, "draw", after, NULL);
    /* the lamp lives as long as the widget; without one, a mark that it is done */
    g_object_set_qdata_full(G_OBJECT(w), done, lamp ? (gpointer)lamp : g_new0(char, 1), g_free);
}

/* Every widget is dressed once, when it is realized: the app's own as well
 * as those GTK makes (dialogs, menus, the file chooser). */
static gboolean on_any_realize(GSignalInvocationHint *hint, guint n, const GValue *v, gpointer d)
{
    (void)hint;
    (void)d;
    if (n > 0 && G_VALUE_HOLDS(&v[0], GTK_TYPE_WIDGET)) skin(g_value_get_object(&v[0]));
    return TRUE;
}

static void look_init(void)
{
    GtkCssProvider *css = gtk_css_provider_new();
    gtk_css_provider_load_from_data(css, app_css, -1, NULL);
    gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), GTK_STYLE_PROVIDER(css),
                                              GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(css);
    /* The look is laid over GTK's built-in theme, whatever the desktop uses.
     * Dialogs draw their own frame too, so their corners match. */
    g_object_set(gtk_settings_get_default(), "gtk-theme-name", "Adwaita", "gtk-application-prefer-dark-theme", TRUE,
                 "gtk-dialogs-use-header", TRUE, NULL);
    g_type_class_unref(g_type_class_ref(GTK_TYPE_WIDGET)); /* its signals must exist */
    g_signal_add_emission_hook(g_signal_lookup("realize", GTK_TYPE_WIDGET), 0, on_any_realize, NULL, NULL);
    GList *icons = NULL;
    static const int sizes[] = { 16, 24, 32, 48, 64, 128, 256 };
    for (size_t i = 0; i < G_N_ELEMENTS(sizes); i++) icons = g_list_append(icons, logo_pixbuf(sizes[i]));
    gtk_window_set_default_icon_list(icons);
    g_list_free_full(icons, g_object_unref);
}
