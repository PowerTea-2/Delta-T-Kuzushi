// Delta-T desktop app (GTK 3, Linux and Windows).
//
// The engine is Delta-T.c itself, compiled in: same protocol, files, contacts,
// settings and log as the terminal program.  Network work runs on one worker
// thread; what the engine prints is shown under "Details", its progress
// drives the wire at the bottom.
//
// Build: make gui   (see the Makefile)
#define DELTA_T_NO_MAIN
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#pragma GCC diagnostic ignored "-Wunused-const-variable"
#include "../Delta-T.c"
#pragma GCC diagnostic pop

#include <gtk/gtk.h>
#include <glib/gstdio.h>
#ifndef _WIN32
#include <utime.h> /* g_utime() is utime() here */
#endif

#define APP_ID "io.github.powertea2.DeltaT"

/* ---------------------------------------------------------------------
 * Look.  Indigo-dyed cotton: the ground is ai (indigo); text and the main
 * buttons are kinari (unbleached cotton).  Gold (kihada) marks what is live
 * or proven: a paired contact, data moving, keyboard focus.  Vermilion (shu)
 * marks faults.  Success is the normal state and needs no colour.
 * --------------------------------------------------------------------- */
/* Fixed-width text only where people compare characters: addresses,
 * identities, codes.  Pango falls through the list. */
#define MONO "\"Cascadia Mono\", \"JetBrains Mono\", Consolas, \"DejaVu Sans Mono\", monospace"

static const char *const app_css =
    "@define-color ai #141b2e;\n"
    "@define-color ai_mid #1a2338;\n"
    "@define-color ai_lift #232e49;\n"
    "@define-color seam #2d3957;\n"
    "@define-color kinari #ece5d6;\n"
    "@define-color nezumi #8d96ae;\n"
    "@define-color kihada #edb146;\n"
    "@define-color shu #ef5d47;\n"
    "window, .background { background-color: @ai; color: @kinari; }\n"
    "decoration { border-radius: 9px 9px 0 0; box-shadow: 0 4px 14px 2px alpha(black, 0.5), 0 0 0 1px @seam; }\n"
    "window.solid-csd decoration { border-radius: 0; box-shadow: none; border: 1px solid @seam; margin: 0;"
    "  background-color: @ai; }\n"
    "window.maximized decoration, window.tiled decoration { border-radius: 0; }\n"
    "headerbar { background: @ai; background-image: none; border: none; border-bottom: 1px solid @seam;"
    "  box-shadow: none; min-height: 42px; padding: 0 6px 0 14px; }\n"
    "headerbar:backdrop { background: @ai; }\n"
    "headerbar button.titlebutton { color: @nezumi; background: transparent; border: none; box-shadow: none;"
    "  padding: 4px; }\n"
    "headerbar button.titlebutton:hover { color: @kinari; background: alpha(@kinari, 0.07); }\n"
    ".brand { font-weight: 800; font-size: 14px; }\n"
    "stackswitcher button { background: transparent; border: none; border-radius: 0; box-shadow: none;"
    "  color: @nezumi; font-weight: 600; padding: 0 13px; margin: 0; min-height: 41px; }\n"
    "stackswitcher button:hover { color: @kinari; background: transparent; }\n"
    "stackswitcher button:checked { color: @kinari; background: transparent; box-shadow: inset 0 -2px @kihada; }\n"
    "stackswitcher button:backdrop { color: alpha(@nezumi, 0.8); }\n"
    "stackswitcher button:checked:backdrop { color: alpha(@kinari, 0.8); }\n"
    ".view-title, .h1 { font-size: 19px; font-weight: 700; }\n"
    ".person { font-size: 21px; font-weight: 700; }\n"
    ".muted { color: @nezumi; }\n"
    ".small { font-size: 11.5px; }\n"
    ".strong { font-weight: 600; }\n"
    ".mono, .code { font-family: " MONO "; }\n"
    ".mono { font-size: 12px; }\n"
    ".num { font-feature-settings: \"tnum\"; }\n"
    ".tile { background: @ai_mid; border: 1px solid @seam; border-radius: 10px; padding: 14px 16px; }\n"
    ".tile-title { font-weight: 700; font-size: 13px; }\n"
    ".listframe { background: @ai_mid; border: 1px solid @seam; border-radius: 10px; }\n"
    ".dropzone { border: 1px dashed alpha(@nezumi, 0.5); border-radius: 8px; padding: 12px 14px;"
    "  background: alpha(@ai, 0.6); }\n"
    ".dropzone.hover { border-color: @kihada; background: alpha(@kihada, 0.07); }\n"
    ".people { background: @ai_mid; border-right: 1px solid @seam; }\n"
    ".people list { background: transparent; }\n"
    ".people row { padding: 7px 10px; margin: 1px 8px; border-radius: 7px; color: @kinari; }\n"
    ".people row:hover { background: alpha(@kinari, 0.04); }\n"
    ".people row:selected { background: @ai_lift; color: @kinari; }\n"
    ".people row:selected .muted { color: alpha(@kinari, 0.72); }\n"
    ".seal { min-width: 9px; min-height: 9px; border-radius: 2px; background: @kihada; }\n"
    ".seal.open, .seal.code { background: transparent; border: 1.5px solid @nezumi; min-width: 6px;"
    "  min-height: 6px; }\n"
    ".seal.code { border-style: dashed; }\n"
    ".count { color: @kihada; font-weight: 700; font-size: 11.5px; }\n"
    ".badge { border-radius: 4px; padding: 0 6px; font-size: 11px; font-weight: 700;"
    "  background: alpha(@kihada, 0.14); color: @kihada; }\n"
    ".state { font-weight: 800; font-size: 14px; color: @nezumi; }\n"
    ".state.on { color: @kihada; }\n"
    "button { background: @ai_lift; background-image: none; color: @kinari; border: 1px solid @seam;"
    "  border-radius: 7px; padding: 4px 12px; min-height: 20px; box-shadow: none; text-shadow: none;"
    "  -gtk-icon-shadow: none; }\n"
    "button:hover { background: shade(@ai_lift, 1.18); }\n"
    "button:active, button:checked { background: shade(@ai_lift, 0.88); }\n"
    "button:disabled { color: alpha(@kinari, 0.32); background: alpha(@ai_lift, 0.45);"
    "  border-color: alpha(@seam, 0.5); }\n"
    "button.suggested-action { background: @kinari; color: @ai; border-color: @kinari; font-weight: 700;"
    "  padding: 4px 18px; }\n"
    "button.suggested-action:hover { background: #fffaf0; }\n"
    "button.suggested-action:disabled { background: alpha(@kinari, 0.14); color: alpha(@kinari, 0.4);"
    "  border-color: transparent; }\n"
    "button.destructive-action { background: transparent; color: @shu; border-color: alpha(@shu, 0.45); }\n"
    "button.destructive-action:hover { background: alpha(@shu, 0.1); }\n"
    "button.flat { background: transparent; border-color: transparent; color: @nezumi; }\n"
    "button.flat:hover { background: alpha(@kinari, 0.06); color: @kinari; }\n"
    "button.flat:disabled { background: transparent; color: alpha(@nezumi, 0.4); }\n"
    "button.small { padding: 0 8px; min-height: 18px; font-size: 11.5px; }\n"
    "button.flat:checked { background: alpha(@kinari, 0.08); color: @kinari; }\n"
    ".details-pane { border-top: 1px solid @seam; }\n"
    "button:focus, switch:focus, stackswitcher button:focus { outline-color: alpha(@kihada, 0.85);"
    "  outline-style: solid; outline-width: 2px; outline-offset: 1px; }\n"
    "row:focus { outline-color: alpha(@kihada, 0.7); outline-style: solid; outline-width: 1px;"
    "  outline-offset: -2px; }\n"
    "entry, spinbutton { background: @ai; color: @kinari; border: 1px solid @seam; border-radius: 7px;"
    "  box-shadow: none; caret-color: @kihada; }\n"
    "entry { padding: 3px 10px; min-height: 26px; }\n"
    "entry:focus, spinbutton:focus { border-color: @kihada; }\n"
    "entry:disabled, spinbutton:disabled { color: alpha(@kinari, 0.4); background: alpha(@ai, 0.5); }\n"
    "spinbutton entry { border: none; background: transparent; min-width: 56px; }\n"
    "spinbutton button { border: none; background: transparent; color: @nezumi; border-radius: 0; }\n"
    "spinbutton button:hover { color: @kinari; }\n"
    "selection, entry selection, label selection { background: alpha(@kihada, 0.35); color: @kinari; }\n"
    "combobox button { padding: 3px 10px; min-height: 22px; }\n"
    "menu, .menu, .context-menu { background: @ai_mid; border: 1px solid @seam; padding: 4px; }\n"
    "menuitem { padding: 6px 12px; border-radius: 6px; color: @kinari; }\n"
    "menuitem:hover { background: @ai_lift; }\n"
    "switch { background: @seam; border: none; border-radius: 12px; min-width: 34px; min-height: 18px; }\n"
    "switch:checked { background: @kihada; }\n"
    "switch slider { background: @kinari; border: none; border-radius: 50%; min-width: 14px; min-height: 14px;"
    "  margin: 2px; box-shadow: none; }\n"
    "progressbar.wire trough { background: transparent; border: none; border-radius: 0; min-height: 2px; }\n"
    "progressbar.wire progress { background: @kihada; background-image: none; border: none; border-radius: 0;"
    "  min-height: 2px; }\n"
    ".footer { background: @ai_mid; border-top: 1px solid @seam; }\n"
    ".footer-row { padding: 5px 10px 5px 14px; }\n"
    ".details, .details text { background: #0f1526; color: #a9b3c9; font-family: " MONO "; font-size: 11px; }\n"
    ".bigcode { font-family: " MONO "; font-size: 22px; font-weight: 700; color: @kihada; }\n"
    "list { background: transparent; color: @kinari; }\n"
    "list row { color: @kinari; }\n"
    "list.rows row { background: transparent; padding: 8px 14px; border-bottom: 1px solid alpha(@seam, 0.55); }\n"
    "list.rows row:hover { background: alpha(@kinari, 0.025); }\n"
    ".tag { font-size: 11px; font-weight: 700; color: @shu; }\n"
    ".error { color: @shu; }\n"
    ".ok { color: @kihada; }\n"
    "scrollbar { background: transparent; border: none; }\n"
    "scrollbar slider { background: alpha(@nezumi, 0.35); border: none; border-radius: 6px; min-width: 5px;"
    "  min-height: 24px; }\n"
    "scrollbar slider:hover { background: alpha(@nezumi, 0.6); }\n"
    "tooltip, tooltip.background { background: @ai_lift; color: @kinari; border: 1px solid @seam; }\n"
    "separator { background: @seam; min-height: 1px; min-width: 1px; }\n";

/* The same colours for drawing. */
typedef struct {
    double r, g, b;
} rgb_t;
#define HEX_RGB(h) { ((h) >> 16 & 255) / 255.0, ((h) >> 8 & 255) / 255.0, ((h) & 255) / 255.0 }
static const rgb_t C_AI = HEX_RGB(0x141b2e), C_SEAM = HEX_RGB(0x2d3957), C_KINARI = HEX_RGB(0xece5d6),
                   C_KIHADA = HEX_RGB(0xedb146), C_SHU = HEX_RGB(0xef5d47), C_ICON = HEX_RGB(0x182139);

static void set_rgb(cairo_t *cr, rgb_t c, double a)
{
    cairo_set_source_rgba(cr, c.r, c.g, c.b, a);
}

static void rounded(cairo_t *cr, double x, double y, double w, double h, double r)
{
    cairo_new_sub_path(cr);
    cairo_arc(cr, x + w - r, y + r, r, -G_PI / 2, 0);
    cairo_arc(cr, x + w - r, y + h - r, r, 0, G_PI / 2);
    cairo_arc(cr, x + r, y + h - r, r, G_PI / 2, G_PI);
    cairo_arc(cr, x + r, y + r, r, G_PI, 3 * G_PI / 2);
    cairo_close_path(cr);
}

/* The delta: an outlined triangle around a solid one (as in
 * packaging/icons/delta-t.svg).  tile: on the app icon's rounded square. */
static void draw_logo(cairo_t *cr, double size, bool tile)
{
    cairo_save(cr);
    cairo_scale(cr, size / 256.0, size / 256.0);
    if (tile) {
        rounded(cr, 8, 8, 240, 240, 56);
        set_rgb(cr, C_ICON, 1);
        cairo_fill(cr);
        rounded(cr, 8.75, 8.75, 238.5, 238.5, 55.25);
        set_rgb(cr, C_SEAM, 1);
        cairo_set_line_width(cr, 1.5);
        cairo_stroke(cr);
    }
    set_rgb(cr, C_KIHADA, 1);
    cairo_move_to(cr, 128, 58);
    cairo_line_to(cr, 198, 186);
    cairo_line_to(cr, 58, 186);
    cairo_close_path(cr);
    cairo_set_line_width(cr, 20);
    cairo_set_line_join(cr, CAIRO_LINE_JOIN_ROUND);
    cairo_stroke(cr);
    cairo_move_to(cr, 128, 122);
    cairo_line_to(cr, 152, 166);
    cairo_line_to(cr, 104, 166);
    cairo_close_path(cr);
    cairo_fill(cr);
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
 * State
 * --------------------------------------------------------------------- */
enum { OP_NONE,
       OP_SEND,
       OP_RECV,
       OP_PAIR,
       OP_SERVER,
       OP_RELEASE,
       OP_SELFTEST,
       OP_FETCH };

typedef struct {
    int op;
    int rc;
    char path[PATH_MAX];     /* send: file/folder; receive: folder; release: destination */
    char peer[300];          /* alias or address to dial, "" = wait */
    char contact[ALIAS_LEN]; /* paired contact for the session, "" = code / any */
    bool any;                /* receive from any paired contact */
    bool all;                /* collect: everything queued, not just the oldest */
    bool nothing;            /* out: the server had nothing queued */
    int got;                 /* out: items collected */
    bool inviter;            /* pairing: showed the code */
    dt3_qitem_t item;        /* release */
    dt3_pairing_t P;         /* pairing result */
    dt3_addr_t seen;
    GtkWidget *code_entry;   /* one-time code to clear once used */
} job_t;

static GtkWidget *win, *stack;
static mpcp_config_t g_cfg;  /* settings as saved */
static mpcp_config_t g_wcfg; /* the running job's copy (holds the one-time code) */
static int busy_op = OP_NONE;
static bool cancel_wanted, quit_after_job;
static GPtrArray *busy_widgets; /* made insensitive while a job runs */
static char last_saved[PATH_MAX];

/* footer */
static GtkWidget *f_wire, *f_status, *f_detail, *f_bar, *f_rate, *f_info, *f_cancel, *f_open, *f_addrs, *f_addrs_row;
static GtkWidget *details_rev, *details_view;
static GString *out_line, *addrs;

/* People: the contacts column and the selected person's page */
static struct {
    GtkWidget *list, *any, *pair, *me;
    GtkWidget *name, *seal, *state, *addr_k, *addr, *id_k, *id, *edit, *remove, *hist;
    char alias[ALIAS_LEN]; /* the selected contact; "" = someone with a one-time code */
    bool syncing;          /* the list is being rebuilt */
    bool chosen;           /* a row was picked: keep it */
} pp;

static struct {
    GtkWidget *drop, *empty, *chosen, *name, *info, *addr_box, *addr, *code_box, *code, *noaddr, *err, *go;
    char path[PATH_MAX];
} snd;

static struct {
    GtkWidget *dir_btn, *code_box, *code, *addr_box, *addr, *collect_box, *all, *collect, *wait, *err;
    char dir[PATH_MAX];
    bool picked; /* chosen here; otherwise the download folder from Settings */
} rcv;

/* progress, written by the engine thread */
typedef struct {
    bool sending, final, fresh;
    uint64_t done, total;
    double rate;
} prog_t;

static GMutex prog_mu;
static prog_t prog;

static void refresh_all(void);
static void start_job(job_t *j);
static void server_refresh(void);
static void inbox_refresh(void);
static void outbox_list(void);
static void history_fill(void);
static int queued_for(const char *alias);
static void contact_edit(GtkButton *b, gpointer d);
static void contact_remove(GtkButton *b, gpointer d);
static void contact_add(GtkButton *b, gpointer d);
static void pair_open(GtkButton *b, gpointer d);
typedef struct ob_copy ob_copy_t;
static ob_copy_t *ob_copy; /* a copy into the outbox in progress, NULL when idle */

static void add_class(GtkWidget *w, const char *c)
{
    gtk_style_context_add_class(gtk_widget_get_style_context(w), c);
}

/* Text for GTK must be valid UTF-8.  File names and peer-supplied text
 * need not be: shown with replacement characters instead of being
 * dropped with a warning. */
static char *utf8_shown(const char *s)
{
    return g_utf8_validate(s, -1, NULL) ? g_strdup(s) : g_utf8_make_valid(s, -1);
}

static void label_text(GtkWidget *l, const char *s)
{
    char *v = utf8_shown(s);
    gtk_label_set_text(GTK_LABEL(l), v);
    g_free(v);
}

/* cls: style classes, separated by spaces. */
static void add_classes(GtkWidget *w, const char *cls)
{
    if (!cls) return;
    char **v = g_strsplit(cls, " ", -1);
    for (char **t = v; *t; t++)
        if (**t) add_class(w, *t);
    g_strfreev(v);
}

static GtkWidget *label(const char *text, const char *cls)
{
    GtkWidget *l = gtk_label_new(NULL);
    if (text) label_text(l, text);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_label_set_line_wrap(GTK_LABEL(l), TRUE);
    add_classes(l, cls);
    return l;
}

static GtkWidget *vbox(int spacing)
{
    return gtk_box_new(GTK_ORIENTATION_VERTICAL, spacing);
}

static GtkWidget *hbox(int spacing)
{
    return gtk_box_new(GTK_ORIENTATION_HORIZONTAL, spacing);
}

static GtkWidget *button(const char *text, const char *cls, GCallback cb, gpointer data)
{
    GtkWidget *b = gtk_button_new_with_label(text);
    add_classes(b, cls);
    if (cb) g_signal_connect(b, "clicked", cb, data);
    return b;
}

/* A panel of related controls, titled in sentence case. */
static GtkWidget *card(const char *title)
{
    GtkWidget *c = vbox(10);
    add_class(c, "tile");
    if (title) gtk_box_pack_start(GTK_BOX(c), label(title, "tile-title"), FALSE, FALSE, 0);
    return c;
}

/* A short name before a control, on one line. */
static GtkWidget *line(const char *name, GtkWidget *control)
{
    GtkWidget *row = hbox(10), *n = label(name, "muted small");
    gtk_label_set_line_wrap(GTK_LABEL(n), FALSE);
    gtk_label_set_width_chars(GTK_LABEL(n), 11);
    gtk_box_pack_start(GTK_BOX(row), n, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), control, TRUE, TRUE, 0);
    return row;
}

/* A setting: its name and what it does on the left, the control on the
 * right.  Switches and numbers keep their size; the rest take the room. */
static GtkWidget *field(const char *name, const char *hint, GtkWidget *control)
{
    GtkWidget *row = hbox(14), *left = vbox(1);
    gtk_box_pack_start(GTK_BOX(left), label(name, "strong"), FALSE, FALSE, 0);
    if (hint) {
        GtkWidget *h = label(hint, "muted small");
        gtk_label_set_max_width_chars(GTK_LABEL(h), 30);
        gtk_box_pack_start(GTK_BOX(left), h, FALSE, FALSE, 0);
    }
    bool compact = GTK_IS_SWITCH(control) || GTK_IS_SPIN_BUTTON(control);
    if (!compact) gtk_widget_set_size_request(left, 150, -1);
    gtk_box_pack_start(GTK_BOX(row), left, compact, compact, 0);
    gtk_widget_set_valign(control, GTK_ALIGN_CENTER);
    gtk_box_pack_end(GTK_BOX(row), control, !compact, !compact, 0);
    return row;
}

/* A view: its title, one line on what it is for, actions on the right. */
static GtkWidget *page(const char *title, const char *intro, GtkWidget **content, GtkWidget **header_end)
{
    GtkWidget *col = vbox(14);
    gtk_widget_set_margin_start(col, 22);
    gtk_widget_set_margin_end(col, 22);
    gtk_widget_set_margin_top(col, 16);
    gtk_widget_set_margin_bottom(col, 18);
    GtkWidget *head = hbox(16), *tt = vbox(2);
    gtk_box_pack_start(GTK_BOX(tt), label(title, "view-title"), FALSE, FALSE, 0);
    if (intro) {
        GtkWidget *i = label(intro, "muted small");
        gtk_label_set_max_width_chars(GTK_LABEL(i), 110);
        gtk_box_pack_start(GTK_BOX(tt), i, FALSE, FALSE, 0);
    }
    gtk_box_pack_start(GTK_BOX(head), tt, TRUE, TRUE, 0);
    if (header_end) {
        *header_end = hbox(8);
        gtk_widget_set_valign(*header_end, GTK_ALIGN_CENTER);
        gtk_box_pack_end(GTK_BOX(head), *header_end, FALSE, FALSE, 0);
    }
    gtk_box_pack_start(GTK_BOX(col), head, FALSE, FALSE, 0);
    *content = col;
    return col;
}

/* A button whose text may be long (a name, a path): cut, not widened.  A
 * path is cut in the middle and starts at the left.  gtk_button_set_label()
 * can replace the label, so it is set up again each time. */
static void button_text(GtkWidget *b, const char *text, PangoEllipsizeMode mode, int max_chars)
{
    gtk_button_set_label(GTK_BUTTON(b), text);
    GtkWidget *l = gtk_bin_get_child(GTK_BIN(b));
    if (!GTK_IS_LABEL(l)) return;
    gtk_label_set_ellipsize(GTK_LABEL(l), mode);
    gtk_label_set_max_width_chars(GTK_LABEL(l), max_chars);
    if (mode == PANGO_ELLIPSIZE_MIDDLE) gtk_label_set_xalign(GTK_LABEL(l), 0);
}

static void busy_track(GtkWidget *w)
{
    g_ptr_array_add(busy_widgets, w);
}

static void message(GtkMessageType type, const char *title, const char *text)
{
    GtkWidget *d = gtk_message_dialog_new(GTK_WINDOW(win), GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, type,
                                          GTK_BUTTONS_CLOSE, "%s", title);
    if (text) gtk_message_dialog_format_secondary_text(GTK_MESSAGE_DIALOG(d), "%s", text);
    gtk_dialog_run(GTK_DIALOG(d));
    gtk_widget_destroy(d);
}

static bool confirm(const char *title, const char *text, const char *yes, bool danger)
{
    GtkWidget *d = gtk_message_dialog_new(GTK_WINDOW(win), GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
                                          GTK_MESSAGE_QUESTION, GTK_BUTTONS_NONE, "%s", title);
    if (text) gtk_message_dialog_format_secondary_text(GTK_MESSAGE_DIALOG(d), "%s", text);
    gtk_dialog_add_button(GTK_DIALOG(d), "Cancel", GTK_RESPONSE_CANCEL);
    GtkWidget *b = gtk_dialog_add_button(GTK_DIALOG(d), yes, GTK_RESPONSE_ACCEPT);
    add_class(b, danger ? "destructive-action" : "suggested-action");
    bool ok = gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT;
    gtk_widget_destroy(d);
    return ok;
}

/* The system's own file / folder chooser.  Returns a '/'-separated path or NULL. */
static char *choose(GtkFileChooserAction action, const char *title, const char *start)
{
    GtkFileChooserNative *n = gtk_file_chooser_native_new(title, GTK_WINDOW(win), action, "_Select", "_Cancel");
    if (start && *start) gtk_file_chooser_set_current_folder(GTK_FILE_CHOOSER(n), start);
    char *r = NULL;
    if (gtk_native_dialog_run(GTK_NATIVE_DIALOG(n)) == GTK_RESPONSE_ACCEPT)
        r = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(n));
    g_object_unref(n);
#ifdef _WIN32
    if (r) dt_slashes(r);
#endif
    return r;
}

static void open_folder(const char *path)
{
    char *dir = g_file_test(path, G_FILE_TEST_IS_DIR) ? g_strdup(path) : g_path_get_dirname(path);
    char *uri = g_filename_to_uri(dir, NULL, NULL);
    if (uri) gtk_show_uri_on_window(GTK_WINDOW(win), uri, GDK_CURRENT_TIME, NULL);
    g_free(uri);
    g_free(dir);
}

static void copy_text(const char *t)
{
    gtk_clipboard_set_text(gtk_clipboard_get(GDK_SELECTION_CLIPBOARD), t, -1);
}

static void reload_config(void)
{
    mpcp_config_defaults(&g_cfg);
    (void)mpcp_config_load_default(&g_cfg);
}

static void human_size(uint64_t b, char *out, size_t cap)
{
    ui_size(b, out, cap);
}

/* ---------------------------------------------------------------------
 * Engine output -> Details, status line, addresses
 * --------------------------------------------------------------------- */
static int orig_out = -1;
static int out_pipe[2] = { -1, -1 };

/* ---------------------------------------------------------------------
 * The wire: a row of identical cells in the footer, as every datagram
 * Delta-T sends is the same size and looks the same.  Dim when idle; one
 * cell sweeps while it waits for the other side; cells flicker at random
 * while data flows (data and decoys cannot be told apart); vermilion after
 * a failure.
 * --------------------------------------------------------------------- */
enum { WIRE_IDLE,
       WIRE_WAIT,
       WIRE_LIVE,
       WIRE_DONE,
       WIRE_FAIL };
#define WIRE_CELLS 12
#define WIRE_CW 5.0
#define WIRE_GAP 2.0

static struct {
    int state;
    guint timer, step;
    gint64 since;
    bool on[WIRE_CELLS];
} wire;

/* The desktop's choice: no animations means none here either. */
static bool animations_on(void)
{
    gboolean on = TRUE;
    g_object_get(gtk_settings_get_default(), "gtk-enable-animations", &on, NULL);
    return on;
}

static gboolean wire_tick(gpointer d)
{
    (void)d;
    wire.step++;
    if (wire.state == WIRE_LIVE)
        for (int i = 0; i < WIRE_CELLS; i++) wire.on[i] = g_random_int_range(0, 100) < 45;
    if (wire.state == WIRE_DONE && g_get_monotonic_time() - wire.since > 1500000) wire.state = WIRE_IDLE;
    if (f_wire) gtk_widget_queue_draw(f_wire);
    bool moving = (wire.state == WIRE_WAIT || wire.state == WIRE_LIVE) && animations_on();
    if (moving || wire.state == WIRE_DONE) return G_SOURCE_CONTINUE;
    wire.timer = 0;
    return G_SOURCE_REMOVE;
}

static void wire_set(int state)
{
    if (state == wire.state) return;
    wire.state = state;
    wire.since = g_get_monotonic_time();
    wire.step = 0;
    for (int i = 0; i < WIRE_CELLS; i++) wire.on[i] = i % 3 == 0;
    if (state != WIRE_IDLE && state != WIRE_FAIL && !wire.timer) wire.timer = g_timeout_add(90, wire_tick, NULL);
    if (f_wire) gtk_widget_queue_draw(f_wire);
}

static gboolean on_wire_draw(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    const double ch = 12;
    double y = (gtk_widget_get_allocated_height(w) - ch) / 2;
    bool moving = animations_on();
    int head = moving ? (int)(wire.step % (WIRE_CELLS + 5)) : 0;
    for (int i = 0; i < WIRE_CELLS; i++) {
        double x = i * (WIRE_CW + WIRE_GAP), a = 0;
        rgb_t c = C_KIHADA;
        switch (wire.state) {
        case WIRE_WAIT:
            if (head - i >= 0 && head - i < 4) a = 1.0 - (head - i) * 0.28;
            break;
        case WIRE_LIVE: a = (moving ? wire.on[i] : i % 2 == 0) ? 1 : 0; break;
        case WIRE_DONE: a = 1; break;
        case WIRE_FAIL:
            c = C_SHU;
            a = 1;
            break;
        default: break;
        }
        set_rgb(cr, C_SEAM, 1);
        cairo_rectangle(cr, x, y, WIRE_CW, ch);
        cairo_fill(cr);
        if (a > 0) {
            set_rgb(cr, c, a);
            cairo_rectangle(cr, x, y, WIRE_CW, ch);
            cairo_fill(cr);
        }
    }
    return FALSE;
}

/* The footer's status: what is happening, and a detail after it.
 * state: "busy" (waiting for the other side), "error" or NULL. */
static void status_set(const char *state, const char *text, const char *detail)
{
    GtkStyleContext *c = gtk_widget_get_style_context(f_status);
    gtk_style_context_remove_class(c, "error");
    if (state && !strcmp(state, "error")) {
        gtk_style_context_add_class(c, "error");
        wire_set(WIRE_FAIL);
    } else if (state && !strcmp(state, "busy")) {
        wire_set(WIRE_WAIT);
    }
    if (text) label_text(f_status, text);
    if (detail) label_text(f_detail, detail);
}

static void details_append(const char *s)
{
    GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(details_view));
    GtkTextIter end;
    gtk_text_buffer_get_end_iter(b, &end);
    char *v = utf8_shown(s);
    gtk_text_buffer_insert(b, &end, v, -1);
    g_free(v);
    int n = gtk_text_buffer_get_char_count(b);
    if (n > 400000) {
        GtkTextIter a, z;
        gtk_text_buffer_get_start_iter(b, &a);
        gtk_text_buffer_get_iter_at_offset(b, &z, n - 300000);
        gtk_text_buffer_delete(b, &a, &z);
    }
    gtk_text_view_scroll_mark_onscreen(GTK_TEXT_VIEW(details_view), gtk_text_buffer_get_insert(b));
    GtkTextIter e2;
    gtk_text_buffer_get_end_iter(b, &e2);
    gtk_text_buffer_place_cursor(b, &e2);
}

static bool addrs_has(const char *item)
{
    size_t n = strlen(item);
    for (const char *p = addrs->str; (p = strstr(p, item)) != NULL; p += n)
        if ((p == addrs->str || p[-1] == ' ') && (p[n] == '\0' || p[n] == ' ')) return true;
    return false;
}

static void out_handle_line(char *l)
{
    while (*l == ' ' || *l == '\r') l++;
    l[strcspn(l, "\r")] = '\0';
    if (!*l) return;
    if (*l == '(' && strstr(l, " **: ")) return; /* a GLib/GTK log line: Details only */
    if (!strncmp(l, "-- ", 3)) { /* a section banner: the phase */
        char *t = l + 3, *e = strstr(t, " -");
        if (e) *e = '\0';
        if (busy_op != OP_NONE) label_text(f_status, t);
        if (busy_op == OP_SERVER && !strcmp(t, "Waiting")) { /* a session ended: show what changed */
            g_mutex_lock(&prog_mu);
            prog.fresh = false; /* its last progress update is old news now */
            g_mutex_unlock(&prog_mu);
            gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(f_bar), 0);
            gtk_widget_hide(f_rate);
            wire_set(WIRE_WAIT);
            inbox_refresh();
            server_refresh();
            outbox_list();
        }
        return;
    }
    bool lan = !strncmp(l, "LAN ", 4), net = !strncmp(l, "INTERNET ", 9);
    if (lan || net) {
        char *a = l + (lan ? 4 : 9);
        while (*a == ' ') a++;
        char addr[128];
        snprintf(addr, sizeof(addr), "%.*s", (int)strcspn(a, " "), a);
        char *item = g_strdup_printf("%s %s", lan ? "LAN" : "Internet", addr);
        /* collecting needs none (it dials out), and runs one session per item */
        if (busy_op != OP_FETCH && !addrs_has(item) && strcmp(addr, "unknown") && strcmp(addr, "(no")) {
            if (addrs->len) g_string_append(addrs, "    ");
            g_string_append(addrs, item);
            label_text(f_addrs, addrs->str);
            gtk_widget_show(f_addrs_row);
        }
        g_free(item);
        return;
    }
    if (!strncmp(l, "Saved to: ", 10)) snprintf(last_saved, sizeof(last_saved), "%s", l + 10);
    if (!strncmp(l, "Released to ", 12)) snprintf(last_saved, sizeof(last_saved), "%s", l + 12);
    char *c = strstr(l, " - Ctrl-C to stop");
    if (c) *c = '\0';
    if (!strncmp(l, "Unpacked ", 9) && strstr(l, " into ")) {
        char *p = strstr(l, " into ") + 6, *q = strstr(p, " (unsafe");
        snprintf(last_saved, sizeof(last_saved), "%.*s", q ? (int)(q - p) : (int)strlen(p), p);
    }
    label_text(f_detail, l);
}

static gboolean on_output(gpointer data)
{
    char *s = data;
    details_append(s);
    for (char *p = s; *p; p++) {
        if (*p == '\n') {
            out_handle_line(out_line->str);
            g_string_truncate(out_line, 0);
        } else if (*p != '\r' || p[1] == '\n') {
            g_string_append_c(out_line, *p);
        } else {
            g_string_truncate(out_line, 0); /* "\r" rewrites the line */
        }
    }
    g_free(s);
    return G_SOURCE_REMOVE;
}

static gpointer output_reader(gpointer d)
{
    (void)d;
    char buf[4096];
    for (;;) {
        ssize_t n = read(out_pipe[0], buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        if (orig_out >= 0) (void)!write(orig_out, buf, (size_t)n); /* started from a terminal: show it there too */
        g_idle_add(on_output, g_strndup(buf, (gsize)n));
    }
    return NULL;
}

/* Everything the engine prints (stdout and stderr) goes to Details. */
static void capture_output(void)
{
#ifdef _WIN32
    if (_pipe(out_pipe, 1 << 16, _O_BINARY | _O_NOINHERIT) != 0) return;
#else
    if (pipe(out_pipe) != 0) return;
    fcntl(out_pipe[0], F_SETFD, FD_CLOEXEC);
    fcntl(out_pipe[1], F_SETFD, FD_CLOEXEC);
    if (isatty(STDOUT_FILENO)) orig_out = dup(STDOUT_FILENO);
#endif
    fflush(stdout);
    fflush(stderr);
#ifdef _WIN32
    /* A GUI-subsystem program starts with no standard streams at all:
     * give them descriptors 0, 1, 2 (in that order), then redirect. */
    if (_fileno(stdin) < 0) (void)!freopen("NUL", "r", stdin);
    if (_fileno(stdout) < 0) (void)!freopen("NUL", "w", stdout);
    if (_fileno(stderr) < 0) (void)!freopen("NUL", "w", stderr);
    if (_fileno(stdout) >= 0) dup2(out_pipe[1], _fileno(stdout));
    if (_fileno(stderr) >= 0) dup2(out_pipe[1], _fileno(stderr));
#endif
    dup2(out_pipe[1], STDOUT_FILENO);
    dup2(out_pipe[1], STDERR_FILENO);
    close(out_pipe[1]);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    g_thread_unref(g_thread_new("output", output_reader, NULL));
}

/* ---------------------------------------------------------------------
 * Progress
 * --------------------------------------------------------------------- */
static void progress_hook(bool sending, uint64_t done, uint64_t total, double rate, bool final)
{
    g_mutex_lock(&prog_mu);
    prog.sending = sending;
    prog.done = done;
    prog.total = total;
    prog.rate = rate;
    prog.final = final;
    prog.fresh = true;
    g_mutex_unlock(&prog_mu);
}

static gboolean progress_tick(gpointer d)
{
    (void)d;
    if (busy_op == OP_NONE) return G_SOURCE_CONTINUE;
    if (cancel_wanted) g_dt3_interrupted = 1; /* in case the session reset it while starting */
    g_mutex_lock(&prog_mu);
    bool fresh = prog.fresh;
    prog_t p = prog;
    prog.fresh = false;
    g_mutex_unlock(&prog_mu);
    if (!fresh) return G_SOURCE_CONTINUE;
    double frac = p.total ? (double)p.done / (double)p.total : 1.0;
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(f_bar), frac > 1.0 ? 1.0 : frac);
    gtk_widget_show(f_rate);
    char a[32], b[32], r[160], rs[32];
    human_size(p.done, a, sizeof(a));
    human_size(p.total, b, sizeof(b));
    double rate = p.rate;
    human_size((uint64_t)rate, rs, sizeof(rs));
    if (p.final || p.total <= p.done || rate <= 0) {
        snprintf(r, sizeof(r), "%s of %s", a, b);
    } else {
        unsigned left = (unsigned)((double)(p.total - p.done) / rate);
        snprintf(r, sizeof(r), "%s of %s     %s/s     %u:%02u left", a, b, rs, left / 60, left % 60);
    }
    label_text(f_rate, r);
    label_text(f_status, p.sending ? "Sending" : "Receiving");
    if (busy_op != OP_SERVER) gtk_widget_hide(f_addrs_row); /* connected: no longer needed */
    wire_set(WIRE_LIVE);
    return G_SOURCE_CONTINUE;
}

/* ---------------------------------------------------------------------
 * Jobs: one at a time, on a worker thread
 * --------------------------------------------------------------------- */
static int job_session(job_t *j)
{
    dt3_sess_t s;
    memset(&s, 0, sizeof(s));
    s.is_sender = j->op == OP_SEND;
    s.path = j->path;
    s.path_is_dir = !s.is_sender;
    s.timeout_s = s.is_sender ? 180 : 0;
    s.any_contact = j->any;
    if (j->contact[0] && !(s.contact = contact_find(j->contact))) return MPCP_ERR_PARAM;
    if (j->peer[0]) {
        mpcp_contact_t *ct = NULL;
        if (dt3_resolve_peer(j->peer, &s.peer, &ct) != 1) return MPCP_ERR_PARAM;
        if (!s.contact) s.peer_label = j->peer;
    }
    int rc = ui_run_session(&g_wcfg, &s);
    j->nothing = s.nothing;
    return rc;
}

/* Collect from a paired contact in server mode: it sends the oldest item
 * it queued for us, one per session.  With j->all, ask again until it has
 * nothing left. */
static int job_fetch(job_t *j)
{
    for (;;) {
        dt3_sess_t s;
        memset(&s, 0, sizeof(s));
        s.path = j->path;
        s.path_is_dir = true;
        s.timeout_s = 45;
        mpcp_contact_t *ct = NULL;
        if (!(s.contact = contact_find(j->contact)) || dt3_resolve_peer(j->contact, &s.peer, &ct) != 1)
            return MPCP_ERR_PARAM;
        int rc = ui_run_session(&g_wcfg, &s);
        if (rc != MPCP_OK) return rc;
        if (s.nothing) {
            j->nothing = true;
            return MPCP_OK;
        }
        j->got++;
        if (!j->all || g_dt3_interrupted || cancel_wanted || j->got >= 10000) return MPCP_OK;
    }
}

static int job_pair(job_t *j)
{
    uint8_t sk[64], pk[32];
    if (dt3_identity(&g_wcfg, sk, pk) != MPCP_OK) {
        fprintf(stderr, "  error: cannot load or create the identity key in %s\n", g_wcfg.auth_keydir);
        return MPCP_ERR_IO;
    }
    sodium_memzero(sk, sizeof(sk));
    dt3_peer_t peer = { .n = 0 };
    if (j->peer[0]) {
        mpcp_contact_t *ct = NULL;
        if (dt3_resolve_peer(j->peer, &peer, &ct) != 1) return MPCP_ERR_PARAM;
    }
    return dt3_pair_connect(&g_wcfg, j->inviter, &peer, pk, &j->P, &j->seen);
}

static gboolean job_done(gpointer data);

static gpointer job_thread(gpointer data)
{
    job_t *j = data;
    switch (j->op) {
    case OP_SEND:
    case OP_RECV: j->rc = job_session(j); break;
    case OP_FETCH: j->rc = job_fetch(j); break;
    case OP_PAIR: j->rc = job_pair(j); break;
    case OP_SERVER: j->rc = run_server(&g_wcfg) == 0 ? MPCP_OK : MPCP_ERR_PARAM; break;
    case OP_RELEASE: j->rc = dt3_release(&g_wcfg, &j->item, j->path); break;
    case OP_SELFTEST: {
        int a = main_test(), b = run_selftest();
        j->rc = (a == 0 && b == 0) ? MPCP_OK : MPCP_ERR_IO;
        break;
    }
    default: j->rc = MPCP_ERR_PARAM;
    }
    sodium_memzero(g_wcfg.psk, sizeof(g_wcfg.psk));
    g_wcfg.psk_len = 0;
    fflush(stdout);
    fflush(stderr);
    g_idle_add(job_done, j);
    return NULL;
}

static void set_busy(int op)
{
    busy_op = op;
    for (guint i = 0; i < busy_widgets->len; i++)
        gtk_widget_set_sensitive(g_ptr_array_index(busy_widgets, i), op == OP_NONE);
    gtk_widget_set_visible(f_cancel, op != OP_NONE);
    gtk_widget_set_visible(f_info, op == OP_NONE);
    if (op == OP_NONE) {
        gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(f_bar), 0);
        gtk_widget_hide(f_rate);
        label_text(f_rate, "");
    }
}

/* Linux: an active firewalld / ufw blocks incoming UDP.  Offer to open the
 * port while the job runs (pkexec asks for the password). */
static bool firewall_ok(void)
{
    static int answer = -1;
    g_cli_open_fw = false;
#ifndef _WIN32
    fw_type_t fw = fw_detect();
    if (fw == FW_NONE) return true;
    if (answer < 0) {
        char t[200];
        snprintf(t, sizeof(t),
                 "%s blocks incoming connections. Open UDP port %u while Delta-T is working? "
                 "Your password is asked; the port is closed again afterwards.",
                 fw_name(fw), g_cfg.port_base);
        answer = confirm("Open the firewall?", t, "Open port", false) ? 1 : 0;
    }
    g_cli_open_fw = answer == 1;
#else
    (void)answer;
#endif
    return true;
}

static void start_job(job_t *j)
{
    if (busy_op != OP_NONE) {
        g_free(j);
        return;
    }
    g_cli_open_fw = false; /* only jobs that wait for the peer open the firewall */
    if (j->op == OP_RECV || j->op == OP_PAIR || j->op == OP_SERVER) firewall_ok();
    g_wcfg = g_cfg;
    last_saved[0] = '\0';
    g_string_truncate(addrs, 0);
    gtk_widget_hide(f_addrs_row);
    gtk_widget_hide(f_open);
    cancel_wanted = false;
    g_dt3_interrupted = 0;
    memset(&prog, 0, sizeof(prog));
    static const char *const what[] = { "", "Sending", "Receiving", "Pairing", "Server running", "Releasing",
                                        "Self-test", "Collecting" };
    status_set("busy", what[j->op], "Starting...");
    details_append("\n");
    set_busy(j->op);
    server_refresh();
    g_thread_unref(g_thread_new("job", job_thread, j));
}

static void on_cancel(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    if (busy_op == OP_NONE) return;
    cancel_wanted = true;
    g_dt3_interrupted = 1;
    label_text(f_detail, "Stopping...");
}

static void pair_finished(job_t *j);

static gboolean job_done(gpointer data)
{
    job_t *j = data;
    int op = j->op;
    bool stopped = cancel_wanted;
    if (g_dt3_interrupted && !cancel_wanted) quit_after_job = true; /* SIGTERM / SIGHUP stopped the job */
    set_busy(OP_NONE);
    char msg[PATH_MAX + 64];
    const char *state = NULL, *hint = NULL;
    if (op == OP_SERVER) {
        snprintf(msg, sizeof(msg), "Server stopped");
    } else if (op == OP_FETCH && j->got && (j->rc != MPCP_OK || stopped)) {
        if (stopped) snprintf(msg, sizeof(msg), "Stopped after collecting %d", j->got);
        else snprintf(msg, sizeof(msg), "Collected %d, then failed: %s", j->got, mpcp_strerror((mpcp_err_t)j->rc));
        if (!stopped) state = "error";
    } else if (op == OP_FETCH && j->rc == MPCP_OK) {
        if (j->got)
            snprintf(msg, sizeof(msg), "Collected %d %s from %s%s", j->got, j->got == 1 ? "item" : "items", j->contact,
                     j->nothing ? " - nothing more queued" : "");
        else snprintf(msg, sizeof(msg), "Nothing queued for you on %s", j->contact);
        if (!j->got) hint = "They add files for you under Server mode > Outbox.";
    } else if (op == OP_FETCH && j->rc == MPCP_ERR_TIMEOUT && !stopped) {
        snprintf(msg, sizeof(msg), "No answer from %s", j->contact);
        hint = "Is Server mode running there? Both sides need each other's current address.";
        state = "error";
    } else if (op == OP_RECV && j->rc == MPCP_OK && j->nothing) {
        snprintf(msg, sizeof(msg), "Nothing queued for you");
        hint = "The other side runs Server mode and has nothing waiting for you.";
    } else if (j->rc == MPCP_OK) {
        snprintf(msg, sizeof(msg), "%s", op == OP_SEND      ? "Sent"
                                         : op == OP_RECV    ? "Received"
                                         : op == OP_PAIR    ? "Connected - compare the safety code"
                                         : op == OP_RELEASE ? "Released - scan it before opening anything inside"
                                                            : "Self-test passed");
    } else if (stopped) {
        snprintf(msg, sizeof(msg), "Stopped");
    } else {
        snprintf(msg, sizeof(msg), "Failed: %s", mpcp_strerror((mpcp_err_t)j->rc));
        state = "error";
    }
    status_set(state, msg, hint ? hint : (last_saved[0] && (j->rc == MPCP_OK || j->got)) ? last_saved : NULL);
    if (!state) wire_set((j->rc == MPCP_OK || j->got) && !stopped && op != OP_SERVER ? WIRE_DONE : WIRE_IDLE);
    gtk_widget_set_visible(f_open, last_saved[0] && (j->rc == MPCP_OK || j->got));
    if (op == OP_PAIR) pair_finished(j);
    if (j->rc == MPCP_OK && j->code_entry) gtk_entry_set_text(GTK_ENTRY(j->code_entry), "");
    sodium_memzero(j, sizeof(*j));
    g_free(j);
    contacts_load();
    reload_config();
    refresh_all();
    if (quit_after_job && !ob_copy) g_application_quit(g_application_get_default());
    return G_SOURCE_REMOVE;
}

/* A one-time code: trimmed, and strong enough (else a hint in *why). */
static bool code_ok(GtkEntry *e, char *out, size_t cap, const char **why)
{
    char *t = g_strstrip(g_strdup(gtk_entry_get_text(e)));
    snprintf(out, cap, "%s", t);
    g_free(t);
    if (!out[0]) {
        *why = "Enter the one-time code, or press New and share it.";
        return false;
    }
    mpcp_config_t c = g_cfg;
    snprintf(c.psk, sizeof(c.psk), "%s", out);
    c.psk_len = strlen(c.psk);
    bool ok = mpcp_config_check_psk(&c) == MPCP_OK;
    sodium_memzero(&c, sizeof(c));
    if (!ok) *why = "That code is too weak or was mistyped. Press New for a strong one.";
    return ok;
}

static void new_code(GtkButton *b, gpointer entry)
{
    (void)b;
    char g[256];
    if (mpcp_generate_psk(g, sizeof(g)) == MPCP_OK) gtk_entry_set_text(GTK_ENTRY(entry), g);
    sodium_memzero(g, sizeof(g));
}

static void copy_entry(GtkButton *b, gpointer entry)
{
    (void)b;
    copy_text(gtk_entry_get_text(GTK_ENTRY(entry)));
}

/* A one-time code in a tile: its name and actions above, the entry below. */
static GtkWidget *code_field(GtkWidget **entry)
{
    GtkWidget *f = vbox(4), *top = hbox(4);
    GtkWidget *n = label("One-time code", "muted small");
    gtk_label_set_line_wrap(GTK_LABEL(n), FALSE);
    gtk_box_pack_start(GTK_BOX(top), n, TRUE, TRUE, 0);
    *entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(*entry), "Type the code you were given, or press New");
    gtk_widget_set_tooltip_text(*entry, "Eight words, e.g. orbit-velvet-... Both sides type the same code.");
    gtk_entry_set_width_chars(GTK_ENTRY(*entry), 8);
    add_class(*entry, "code");
    gtk_box_pack_end(GTK_BOX(top), button("Copy", "flat small", G_CALLBACK(copy_entry), *entry), FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(top), button("New", "flat small", G_CALLBACK(new_code), *entry), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(f), top, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(f), *entry, FALSE, FALSE, 0);
    return f;
}

/* ---------------------------------------------------------------------
 * The transaction log, read for Activity, each person's history and the
 * server's refused connections
 * --------------------------------------------------------------------- */
typedef struct {
    char what[16], peer[80], name[300], status[120], note[200], addr[80];
    uint64_t size;
    gint64 when; /* Unix time; 0 = unreadable */
} lg_entry_t;

static GArray *lg_cache; /* newest first */

/* key="quoted" or key=token from a log line. */
static void log_field(const char *line, const char *key, char *out, size_t cap)
{
    out[0] = '\0';
    char k[32];
    snprintf(k, sizeof(k), " %s=", key);
    const char *p = strstr(line, k);
    if (!p) return;
    p += strlen(k);
    size_t n;
    if (*p == '"') {
        p++;
        const char *e = strchr(p, '"');
        n = e ? (size_t)(e - p) : strlen(p);
    } else {
        n = strcspn(p, " ");
    }
    snprintf(out, cap, "%.*s", (int)(n < cap ? n : cap - 1), p);
}

static void log_load(void)
{
    if (!lg_cache) lg_cache = g_array_new(FALSE, TRUE, sizeof(lg_entry_t));
    g_array_set_size(lg_cache, 0);
    FILE *f = fopen(g_cfg.log_file, "r");
    if (!f) return;
    GPtrArray *lines = g_ptr_array_new_with_free_func(g_free);
    char line[2048];
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0]) g_ptr_array_add(lines, g_strdup(line));
        if (lines->len > 1100) g_ptr_array_remove_range(lines, 0, 100);
    }
    fclose(f);
    for (guint i = lines->len; i-- > 0;) {
        const char *l = g_ptr_array_index(lines, i);
        lg_entry_t e;
        memset(&e, 0, sizeof(e));
        char ts[40] = "", size[32];
        if (sscanf(l, "%39s %15s", ts, e.what) != 2) continue;
        log_field(l, "peer", e.peer, sizeof(e.peer));
        log_field(l, "name", e.name, sizeof(e.name));
        log_field(l, "status", e.status, sizeof(e.status));
        log_field(l, "note", e.note, sizeof(e.note));
        log_field(l, "addr", e.addr, sizeof(e.addr));
        log_field(l, "size", size, sizeof(size));
        e.size = strtoull(size, NULL, 10);
        GDateTime *dt = g_date_time_new_from_iso8601(ts, NULL);
        if (dt) {
            e.when = g_date_time_to_unix(dt);
            g_date_time_unref(dt);
        }
        g_array_append_val(lg_cache, e);
    }
    g_ptr_array_unref(lines);
}

/* As short as it can be: 14:32 today, Mon 14:32 this week, 21 Dec. */
static void when_text(gint64 t, char *out, size_t cap)
{
    snprintf(out, cap, "-");
    GDateTime *d = t ? g_date_time_new_from_unix_local(t) : NULL, *now = g_date_time_new_now_local();
    if (d && now) {
        const char *fmt = "%e %b %Y";
        if (g_date_time_get_year(d) == g_date_time_get_year(now)) {
            int dd = g_date_time_get_day_of_year(now) - g_date_time_get_day_of_year(d);
            fmt = dd == 0 ? "%H:%M" : dd > 0 && dd < 6 ? "%a %H:%M" : "%e %b";
        }
        char *s = g_date_time_format(d, fmt);
        if (s) snprintf(out, cap, "%s", s[0] == ' ' ? s + 1 : s);
        g_free(s);
    }
    if (d) g_date_time_unref(d);
    if (now) g_date_time_unref(now);
}

/* What an entry says, in words; with_peer: name the other side. */
static void log_title(const lg_entry_t *e, bool with_peer, char *t, size_t cap)
{
    const char *nm = e->name[0] ? e->name : "(nothing)", *who = strcmp(e->peer, "-") ? e->peer : e->addr;
    const char *w = e->what;
    bool nothing = strstr(e->note, "nothing queued") != NULL;
    if (!strcmp(w, "SEND") && nothing) {
        if (with_peer) snprintf(t, cap, "Nothing queued when %s asked", who);
        else snprintf(t, cap, "Nothing queued when they asked");
    } else if (!strcmp(w, "RECV") && nothing) {
        if (with_peer) snprintf(t, cap, "Nothing queued for you on %s", who);
        else snprintf(t, cap, "Nothing queued for you on their server");
    } else if (!strcmp(w, "SEND")) {
        if (with_peer) snprintf(t, cap, "Sent %s to %s", nm, who);
        else snprintf(t, cap, "Sent %s", nm);
    } else if (!strcmp(w, "RECV")) {
        if (with_peer) snprintf(t, cap, "Received %s from %s", nm, who);
        else snprintf(t, cap, "Received %s", nm);
    } else if (!strcmp(w, "QUEUE")) {
        if (with_peer) snprintf(t, cap, "Queued %s for %s", nm, who);
        else snprintf(t, cap, "Queued %s on your server", nm);
    } else if (!strcmp(w, "UNQUEUE")) {
        if (with_peer) snprintf(t, cap, "Took %s out of %s's queue", nm, who);
        else snprintf(t, cap, "Took %s out of their queue", nm);
    } else if (!strcmp(w, "PAIR")) {
        if (with_peer) snprintf(t, cap, "Paired with %s", who);
        else snprintf(t, cap, "Paired");
    } else if (!strcmp(w, "RELEASE")) {
        if (with_peer) snprintf(t, cap, "Released %s from %s", nm, who);
        else snprintf(t, cap, "Released %s from quarantine", nm);
    } else if (!strcmp(w, "DELETE")) {
        snprintf(t, cap, "Deleted %s from quarantine", nm);
    } else if (!strcmp(w, "REJECT")) {
        snprintf(t, cap, "Refused a connection from %s", e->addr);
    } else if (!strcmp(w, "TAMPER")) {
        if (with_peer) snprintf(t, cap, "Blocked meddling during the session with %s", who);
        else snprintf(t, cap, "Blocked meddling during a session");
    } else {
        snprintf(t, cap, "%s %s", w, nm);
    }
}

static GtkWidget *cell(const char *text, const char *cls, int chars, float xalign)
{
    GtkWidget *l = label(text, cls);
    gtk_label_set_line_wrap(GTK_LABEL(l), FALSE);
    gtk_label_set_width_chars(GTK_LABEL(l), chars);
    gtk_label_set_xalign(GTK_LABEL(l), xalign);
    gtk_widget_set_valign(l, GTK_ALIGN_START);
    return l;
}

/* One entry on one line: when, what, size, and a tag when it failed. */
static GtkWidget *log_row(const lg_entry_t *e, bool with_peer)
{
    char title[500], when[48], sz[32] = "", tip[400];
    log_title(e, with_peer, title, sizeof(title));
    when_text(e->when, when, sizeof(when));
    if (e->size) human_size(e->size, sz, sizeof(sz));
    bool tamper = !strcmp(e->what, "TAMPER"), ok = !strcmp(e->status, "OK") && !tamper;
    GtkWidget *row = gtk_list_box_row_new(), *h = hbox(14), *mid = vbox(2);
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
    GtkWidget *w = cell(when, "muted small num", 10, 0);
    gtk_widget_set_margin_top(w, 1);
    gtk_box_pack_start(GTK_BOX(h), w, FALSE, FALSE, 0);
    GtkWidget *t = label(title, NULL);
    gtk_label_set_line_wrap(GTK_LABEL(t), FALSE);
    gtk_label_set_ellipsize(GTK_LABEL(t), PANGO_ELLIPSIZE_MIDDLE);
    gtk_box_pack_start(GTK_BOX(mid), t, FALSE, FALSE, 0);
    const char *why = tamper ? e->note : e->status + (strncmp(e->status, "FAIL:", 5) ? 0 : 5);
    if (!ok && *why) gtk_box_pack_start(GTK_BOX(mid), label(why, "error small"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(h), mid, TRUE, TRUE, 0);
    GtkWidget *s = cell(sz, "muted small num", 9, 1);
    gtk_widget_set_margin_top(s, 1);
    gtk_box_pack_start(GTK_BOX(h), s, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(h), cell(ok ? "" : tamper ? "Alert" : "Failed", "tag", 6, 1), FALSE, FALSE, 0);
    snprintf(tip, sizeof(tip), "%s%s%s", e->note, e->note[0] && strcmp(e->addr, "-") ? "\n" : "",
             strcmp(e->addr, "-") ? e->addr : "");
    if (tip[0]) {
        char *v = utf8_shown(tip);
        gtk_widget_set_tooltip_text(row, v);
        g_free(v);
    }
    gtk_container_add(GTK_CONTAINER(row), h);
    return row;
}

static GtkWidget *badge(const char *text, const char *extra)
{
    GtkWidget *b = label(text, "badge");
    if (extra) add_class(b, extra);
    gtk_label_set_line_wrap(GTK_LABEL(b), FALSE);
    gtk_widget_set_valign(b, GTK_ALIGN_CENTER);
    return b;
}

static void clear_list(GtkWidget *list)
{
    GList *ch = gtk_container_get_children(GTK_CONTAINER(list));
    for (GList *l = ch; l; l = l->next) gtk_widget_destroy(l->data);
    g_list_free(ch);
}

static GtkWidget *item_list(void)
{
    GtkWidget *l = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(l), GTK_SELECTION_NONE);
    add_class(l, "rows");
    return l;
}

/* An empty list says what will appear in it, and how, in the middle of the
 * room it has.  (The list's placeholder: shown while it has no rows.) */
static void list_empty(GtkWidget *list, const char *text)
{
    GtkWidget *ph = g_object_get_data(G_OBJECT(list), "empty");
    if (!ph) {
        ph = label("", "muted");
        gtk_label_set_xalign(GTK_LABEL(ph), 0.5);
        gtk_label_set_justify(GTK_LABEL(ph), GTK_JUSTIFY_CENTER);
        gtk_label_set_max_width_chars(GTK_LABEL(ph), 54);
        gtk_widget_set_halign(ph, GTK_ALIGN_CENTER);
        gtk_widget_set_valign(ph, GTK_ALIGN_CENTER);
        gtk_widget_set_margin_start(ph, 18);
        gtk_widget_set_margin_end(ph, 18);
        gtk_widget_set_margin_top(ph, 14);
        gtk_widget_set_margin_bottom(ph, 14);
        gtk_widget_show(ph);
        gtk_list_box_set_placeholder(GTK_LIST_BOX(list), ph);
        g_object_set_data(G_OBJECT(list), "empty", ph);
    }
    label_text(ph, text);
}

/* What is wrong with what was asked, under the form; gone when nothing is. */
static void say(GtkWidget *l, const char *text)
{
    label_text(l, text ? text : "");
    gtk_widget_set_visible(l, text && *text);
}

/* A list that takes the room left, scrolling when full. */
static GtkWidget *list_scroll(GtkWidget **list)
{
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    *list = item_list();
    gtk_container_add(GTK_CONTAINER(sw), *list);
    gtk_widget_set_vexpand(sw, TRUE);
    return sw;
}

static GtkWidget *list_frame(GtkWidget **list)
{
    GtkWidget *f = vbox(0);
    add_class(f, "listframe");
    gtk_box_pack_start(GTK_BOX(f), list_scroll(list), TRUE, TRUE, 0);
    gtk_widget_set_vexpand(f, TRUE);
    return f;
}

/* ---------------------------------------------------------------------
 * People.  The column lists contacts, and one row for anyone else (with a
 * one-time code).  The selected person's page sends to them, waits for
 * them, collects from their server and shows what passed between you.
 * --------------------------------------------------------------------- */
static mpcp_contact_t *person(void)
{
    return pp.alias[0] ? contact_find(pp.alias) : NULL;
}

static void send_set_path(const char *p)
{
    struct stat st;
    if (!p || stat(p, &st) != 0 || !(S_ISREG(st.st_mode) || S_ISDIR(st.st_mode))) return;
    snprintf(snd.path, sizeof(snd.path), "%s", p);
#ifdef _WIN32
    dt_slashes(snd.path);
#endif
    char *base = g_path_get_basename(snd.path), info[PATH_MAX + 64], sz[32];
    label_text(snd.name, base);
    if (S_ISDIR(st.st_mode)) snprintf(info, sizeof(info), "Folder     %s", snd.path);
    else {
        human_size((uint64_t)st.st_size, sz, sizeof(sz));
        snprintf(info, sizeof(info), "%s     %s", sz, snd.path);
    }
    label_text(snd.info, info);
    g_free(base);
    gtk_widget_hide(snd.empty);
    gtk_widget_show(snd.chosen);
    say(snd.err, NULL);
    gtk_stack_set_visible_child_name(GTK_STACK(stack), "people");
}

static void send_pick(GtkButton *b, gpointer folder)
{
    (void)b;
    char *p = choose(folder ? GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER : GTK_FILE_CHOOSER_ACTION_OPEN,
                     folder ? "Choose a folder to send" : "Choose a file to send", NULL);
    send_set_path(p);
    g_free(p);
}

static void send_clear(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    snd.path[0] = '\0';
    gtk_widget_hide(snd.chosen);
    gtk_widget_show(snd.empty);
}

static void send_go(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    const char *why = NULL;
    job_t *j = g_new0(job_t, 1);
    j->op = OP_SEND;
    mpcp_contact_t *c = person();
    if (!snd.path[0]) why = "Choose a file or folder first.";
    else if (access(snd.path, R_OK) != 0) why = "That file cannot be read.";
    else if (c && !c->host[0]) why = "No address is stored for them: add one with Edit.";
    else if (c) {
        g_strlcpy(j->peer, c->alias, sizeof(j->peer));
        if (c->paired) g_strlcpy(j->contact, c->alias, sizeof(j->contact));
    } else {
        char *a = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(snd.addr))));
        snprintf(j->peer, sizeof(j->peer), "%s", a);
        g_free(a);
        if (!j->peer[0]) why = "Enter their address: an IP or hostname, e.g. 192.168.1.20.";
    }
    if (!why && !j->contact[0]) {
        if (g_cfg.auth_mode == MPCP_AUTH_ED25519) why = "The stealth profile only sends to paired contacts.";
        else {
            char code[256];
            if (code_ok(GTK_ENTRY(snd.code), code, sizeof(code), &why)) {
                snprintf(g_cfg.psk, sizeof(g_cfg.psk), "%s", code);
                g_cfg.psk_len = strlen(code);
                j->code_entry = snd.code;
            }
            sodium_memzero(code, sizeof(code));
        }
    }
    say(snd.err, why);
    if (why) {
        sodium_memzero(g_cfg.psk, sizeof(g_cfg.psk));
        g_cfg.psk_len = 0;
        g_free(j);
        return;
    }
    snprintf(j->path, sizeof(j->path), "%s", snd.path);
    start_job(j);
    sodium_memzero(g_cfg.psk, sizeof(g_cfg.psk));
    g_cfg.psk_len = 0;
}

static void recv_dir_label(void)
{
    const char *home = g_get_home_dir();
    size_t n = home ? strlen(home) : 0;
    char shown[PATH_MAX + 2];
#ifndef _WIN32
    if (n > 1 && !strncmp(rcv.dir, home, n) && (rcv.dir[n] == '/' || !rcv.dir[n]))
        snprintf(shown, sizeof(shown), "~%s", rcv.dir + n);
    else
#endif
        snprintf(shown, sizeof(shown), "%s", rcv.dir);
    (void)n;
    button_text(rcv.dir_btn, shown, PANGO_ELLIPSIZE_MIDDLE, 30);
}

static void recv_pick_dir(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    char *p = choose(GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER, "Where to save", rcv.dir);
    if (p) {
        snprintf(rcv.dir, sizeof(rcv.dir), "%s", p);
        rcv.picked = true;
        recv_dir_label();
    }
    g_free(p);
}

static bool recv_dir_ok(const char **why)
{
    struct stat st;
    if (stat(rcv.dir, &st) != 0 && mkdir_p(rcv.dir) != MPCP_OK) *why = "Cannot create the folder to save in.";
    else if (access(rcv.dir, W_OK) != 0) *why = "No permission to save in that folder.";
    else return true;
    return false;
}

/* Wait for the selected person, or (any) for whichever paired contact
 * sends first. */
static void recv_go(GtkButton *b, gpointer any)
{
    (void)b;
    const char *why = NULL;
    job_t *j = g_new0(job_t, 1);
    j->op = OP_RECV;
    mpcp_contact_t *c = person();
    if (any) {
        j->any = true;
    } else if (c && c->paired) {
        g_strlcpy(j->contact, c->alias, sizeof(j->contact));
        if (c->host[0]) g_strlcpy(j->peer, c->alias, sizeof(j->peer));
    } else if (g_cfg.auth_mode == MPCP_AUTH_ED25519) {
        why = "The stealth profile only receives from paired contacts.";
    } else {
        char code[256];
        if (code_ok(GTK_ENTRY(rcv.code), code, sizeof(code), &why)) {
            snprintf(g_cfg.psk, sizeof(g_cfg.psk), "%s", code);
            g_cfg.psk_len = strlen(code);
            j->code_entry = rcv.code;
        }
        sodium_memzero(code, sizeof(code));
        if (c) {
            g_strlcpy(j->peer, c->alias, sizeof(j->peer));
        } else {
            char *a = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(rcv.addr))));
            snprintf(j->peer, sizeof(j->peer), "%s", a);
            g_free(a);
        }
    }
    if (!why) (void)recv_dir_ok(&why);
    say(rcv.err, why);
    if (why) {
        sodium_memzero(g_cfg.psk, sizeof(g_cfg.psk));
        g_cfg.psk_len = 0;
        g_free(j);
        return;
    }
    snprintf(j->path, sizeof(j->path), "%s", rcv.dir);
    start_job(j);
    sodium_memzero(g_cfg.psk, sizeof(g_cfg.psk));
    g_cfg.psk_len = 0;
}

/* Collect what the selected contact's server queued for us. */
static void recv_collect(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    const char *why = NULL;
    mpcp_contact_t *c = person();
    if (!c || !c->paired || !c->host[0]) why = "Collecting needs a paired contact with an address.";
    else (void)recv_dir_ok(&why);
    say(rcv.err, why);
    if (why) return;
    job_t *j = g_new0(job_t, 1);
    j->op = OP_FETCH;
    j->all = gtk_switch_get_active(GTK_SWITCH(rcv.all));
    g_strlcpy(j->contact, c->alias, sizeof(j->contact));
    snprintf(j->path, sizeof(j->path), "%s", rcv.dir);
    start_job(j);
}

static void on_drop(GtkWidget *w, GdkDragContext *ctx, gint x, gint y, GtkSelectionData *data, guint info,
                    guint time, gpointer d)
{
    (void)w;
    (void)x;
    (void)y;
    (void)info;
    (void)d;
    char **uris = gtk_selection_data_get_uris(data);
    if (uris && uris[0]) {
        char *p = g_filename_from_uri(uris[0], NULL, NULL);
        if (p && busy_op == OP_NONE) send_set_path(p);
        g_free(p);
    }
    g_strfreev(uris);
    gtk_drag_finish(ctx, TRUE, FALSE, time);
    gtk_style_context_remove_class(gtk_widget_get_style_context(snd.drop), "hover");
}

static gboolean on_drag_motion(GtkWidget *w, GdkDragContext *c, gint x, gint y, guint t, gpointer d)
{
    (void)w;
    (void)c;
    (void)x;
    (void)y;
    (void)t;
    (void)d;
    add_class(snd.drop, "hover");
    return FALSE;
}

static void on_drag_leave(GtkWidget *w, GdkDragContext *c, guint t, gpointer d)
{
    (void)w;
    (void)c;
    (void)t;
    (void)d;
    gtk_style_context_remove_class(gtk_widget_get_style_context(snd.drop), "hover");
}

static bool lg_is_transfer(const lg_entry_t *e)
{
    return !strcmp(e->what, "SEND") || !strcmp(e->what, "RECV");
}

/* What passed between you and the selected person, newest first. */
static void history_fill(void)
{
    if (!pp.hist) return;
    clear_list(pp.hist);
    mpcp_contact_t *c = person();
    int shown = 0;
    for (guint i = 0; lg_cache && i < lg_cache->len && shown < 200; i++) {
        const lg_entry_t *e = &g_array_index(lg_cache, lg_entry_t, i);
        bool theirs = c ? !strcmp(e->peer, c->alias) : lg_is_transfer(e) && !contact_find(e->peer);
        if (!theirs) continue;
        gtk_list_box_insert(GTK_LIST_BOX(pp.hist), log_row(e, !c), -1);
        shown++;
    }
    if (!shown)
        list_empty(pp.hist, c ? "Nothing sent or received between you yet."
                              : "Transfers made with a one-time code are listed here.");
    gtk_widget_show_all(pp.hist);
}

/* Fill the page for the selected person. */
static void person_show(void)
{
    mpcp_contact_t *c = person();
    if (!c) pp.alias[0] = '\0';
    bool paired = c && c->paired, reach = c && c->host[0];
    char hp[160] = "none stored", fp[20] = "", t[ALIAS_LEN + 64];
    if (reach) dt3_hostport(c->host, c->port, hp, sizeof(hp));
    if (paired) dt3_id_fp(c->pk, fp);
    label_text(pp.name, c ? c->alias : "Someone with a code");
    GtkStyleContext *sc = gtk_widget_get_style_context(pp.seal);
    gtk_style_context_remove_class(sc, "open");
    gtk_style_context_remove_class(sc, "code");
    if (!paired) gtk_style_context_add_class(sc, c ? "open" : "code");
    label_text(pp.state, paired ? "Paired" : c ? "Address only" : "Not in your contacts: both sides type the same one-time code");
    gtk_widget_set_tooltip_text(pp.state, paired ? "No code needed: its identity key is checked on every transfer"
                                          : c   ? "Each transfer needs a one-time code. Pair to stop needing one."
                                                : NULL);
    label_text(pp.addr, hp);
    label_text(pp.id, fp);
    gtk_widget_set_visible(pp.addr_k, c != NULL);
    gtk_widget_set_visible(pp.addr, c != NULL);
    gtk_widget_set_visible(pp.id_k, paired);
    gtk_widget_set_visible(pp.id, paired);
    gtk_widget_set_visible(pp.edit, c != NULL);
    gtk_widget_set_visible(pp.remove, c != NULL);

    gtk_widget_set_visible(snd.addr_box, !c);
    gtk_widget_set_visible(snd.code_box, !paired);
    gtk_widget_set_visible(snd.noaddr, c && !reach);
    gtk_button_set_label(GTK_BUTTON(snd.go), paired ? "Send" : "Send with code");
    gtk_widget_set_visible(rcv.code_box, !paired);
    gtk_widget_set_visible(rcv.addr_box, !c);
    if (paired) snprintf(t, sizeof(t), "Wait for %s", c->alias);
    else snprintf(t, sizeof(t), "Wait with code");
    button_text(rcv.wait, t, PANGO_ELLIPSIZE_END, 22);
    gtk_widget_set_visible(rcv.collect_box, paired && reach);
    gtk_widget_set_visible(rcv.collect, paired && reach);
    if (paired && reach) {
        snprintf(t, sizeof(t), "Ask %s's server for what it queued for you", c->alias);
        gtk_widget_set_tooltip_text(rcv.collect, t);
    }
    say(snd.err, NULL);
    say(rcv.err, NULL);
    history_fill();
}

static GtkWidget *people_row(const char *alias, const char *title, const char *sub, const char *seal, int queued)
{
    GtkWidget *row = gtk_list_box_row_new(), *h = hbox(10), *txt = vbox(1), *s = hbox(0);
    add_class(s, "seal");
    if (seal) add_class(s, seal);
    gtk_widget_set_valign(s, GTK_ALIGN_CENTER);
    gtk_box_pack_start(GTK_BOX(h), s, FALSE, FALSE, 0);
    GtkWidget *t = label(title, "strong"), *u = label(sub, "muted small");
    for (int i = 0; i < 2; i++) {
        gtk_label_set_line_wrap(GTK_LABEL(i ? u : t), FALSE);
        gtk_label_set_ellipsize(GTK_LABEL(i ? u : t), PANGO_ELLIPSIZE_END);
        gtk_box_pack_start(GTK_BOX(txt), i ? u : t, FALSE, FALSE, 0);
    }
    gtk_box_pack_start(GTK_BOX(h), txt, TRUE, TRUE, 0);
    if (queued > 0) {
        char n[16], tip[64];
        snprintf(n, sizeof(n), "%d", queued);
        snprintf(tip, sizeof(tip), "%d waiting for them on your server", queued);
        GtkWidget *q = label(n, "count");
        gtk_widget_set_tooltip_text(q, tip);
        gtk_box_pack_end(GTK_BOX(h), q, FALSE, FALSE, 0);
    }
    g_object_set_data_full(G_OBJECT(row), "alias", g_strdup(alias), g_free);
    gtk_container_add(GTK_CONTAINER(row), h);
    return row;
}

/* Rebuild the column (contacts may have changed), keep the selection. */
static void people_fill(void)
{
    pp.syncing = true;
    clear_list(pp.list);
    if (!pp.chosen && !pp.alias[0] && contact_count) {
        const mpcp_contact_t *first = &contacts[0];
        for (int i = contact_count; i-- > 0;)
            if (contacts[i].paired) first = &contacts[i];
        g_strlcpy(pp.alias, first->alias, sizeof(pp.alias));
    }
    if (!person()) pp.alias[0] = '\0';
    GtkWidget *sel = NULL;
    for (int i = 0; i < contact_count; i++) {
        const mpcp_contact_t *c = &contacts[i];
        char hp[160] = "No address";
        if (c->host[0]) dt3_hostport(c->host, c->port, hp, sizeof(hp));
        GtkWidget *r = people_row(c->alias, c->alias, hp, c->paired ? NULL : "open",
                                  c->paired && c->host[0] ? queued_for(c->alias) : 0);
        gtk_list_box_insert(GTK_LIST_BOX(pp.list), r, -1);
        if (!strcmp(c->alias, pp.alias)) sel = r;
    }
    GtkWidget *r = people_row("", "Someone with a code", "Not in your contacts", "code", 0);
    gtk_list_box_insert(GTK_LIST_BOX(pp.list), r, -1);
    if (!sel) sel = r;
    gtk_widget_show_all(pp.list);
    gtk_list_box_select_row(GTK_LIST_BOX(pp.list), GTK_LIST_BOX_ROW(sel));
    pp.syncing = false;

    mpcp_contact_t *tmp[MAX_CONTACTS];
    gtk_widget_set_visible(pp.any, dt3_paired_list(tmp, false) > 0);
    GtkStyleContext *pc = gtk_widget_get_style_context(pp.pair);
    if (contact_count) gtk_style_context_remove_class(pc, "suggested-action");
    else gtk_style_context_add_class(pc, "suggested-action");
    uint8_t sk[64], pk[32];
    if (dt3_identity(&g_cfg, sk, pk) == MPCP_OK) {
        char fp[20];
        dt3_id_fp(pk, fp);
        label_text(pp.me, fp);
    }
    sodium_memzero(sk, sizeof(sk));
    if (!rcv.picked) {
        snprintf(rcv.dir, sizeof(rcv.dir), "%s", g_cfg.download_dir);
        recv_dir_label();
    }
    person_show();
}

static void on_person(GtkListBox *lb, GtkListBoxRow *row, gpointer d)
{
    (void)lb;
    (void)d;
    if (pp.syncing || !row) return;
    const char *a = g_object_get_data(G_OBJECT(row), "alias");
    g_strlcpy(pp.alias, a ? a : "", sizeof(pp.alias));
    pp.chosen = true;
    person_show();
}

static void person_edit(GtkButton *b, gpointer d)
{
    (void)d;
    char a[ALIAS_LEN];
    g_strlcpy(a, pp.alias, sizeof(a));
    if (a[0]) contact_edit(b, a);
}

static void person_remove(GtkButton *b, gpointer d)
{
    (void)d;
    char a[ALIAS_LEN];
    g_strlcpy(a, pp.alias, sizeof(a));
    if (a[0]) contact_remove(b, a);
}

static GtkWidget *build_send_tile(void)
{
    GtkWidget *t = card("Send");
    snd.drop = vbox(8);
    add_class(snd.drop, "dropzone");
    snd.empty = vbox(10);
    GtkWidget *hint = label("Drop a file or folder here", "muted");
    gtk_label_set_xalign(GTK_LABEL(hint), 0.5);
    gtk_box_pack_start(GTK_BOX(snd.empty), hint, FALSE, FALSE, 0);
    GtkWidget *picks = hbox(8);
    gtk_widget_set_halign(picks, GTK_ALIGN_CENTER);
    GtkWidget *bf = button("Choose file", NULL, G_CALLBACK(send_pick), NULL);
    GtkWidget *bd = button("Choose folder", NULL, G_CALLBACK(send_pick), GINT_TO_POINTER(1));
    busy_track(bf);
    busy_track(bd);
    gtk_box_pack_start(GTK_BOX(picks), bf, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(picks), bd, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(snd.empty), picks, FALSE, FALSE, 0);
    snd.chosen = hbox(12);
    GtkWidget *txt = vbox(2);
    snd.name = label("", "strong");
    gtk_label_set_line_wrap(GTK_LABEL(snd.name), FALSE);
    gtk_label_set_ellipsize(GTK_LABEL(snd.name), PANGO_ELLIPSIZE_MIDDLE);
    snd.info = label("", "muted small num");
    gtk_label_set_ellipsize(GTK_LABEL(snd.info), PANGO_ELLIPSIZE_MIDDLE);
    gtk_label_set_line_wrap(GTK_LABEL(snd.info), FALSE);
    gtk_box_pack_start(GTK_BOX(txt), snd.name, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(txt), snd.info, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(snd.chosen), txt, TRUE, TRUE, 0);
    GtkWidget *chg = button("Change", "flat", G_CALLBACK(send_clear), NULL);
    gtk_widget_set_valign(chg, GTK_ALIGN_CENTER);
    busy_track(chg);
    gtk_box_pack_end(GTK_BOX(snd.chosen), chg, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(snd.drop), snd.empty, TRUE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(snd.drop), snd.chosen, TRUE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(t), snd.drop, TRUE, TRUE, 0);

    snd.addr = gtk_entry_new();
    gtk_entry_set_width_chars(GTK_ENTRY(snd.addr), 8);
    gtk_entry_set_placeholder_text(GTK_ENTRY(snd.addr), "IP or hostname, e.g. 192.168.1.20");
    snd.addr_box = line("Their address", snd.addr);
    gtk_box_pack_start(GTK_BOX(t), snd.addr_box, FALSE, FALSE, 0);
    snd.code_box = code_field(&snd.code);
    gtk_box_pack_start(GTK_BOX(t), snd.code_box, FALSE, FALSE, 0);
    snd.noaddr = label("No address is stored for them. Add one with Edit, above.", "muted small");
    gtk_box_pack_start(GTK_BOX(t), snd.noaddr, FALSE, FALSE, 0);

    GtkWidget *act = hbox(10);
    snd.go = button("Send", "suggested-action", G_CALLBACK(send_go), NULL);
    busy_track(snd.go);
    gtk_box_pack_end(GTK_BOX(act), snd.go, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(t), act, FALSE, FALSE, 0);
    snd.err = label("", "error small");
    gtk_widget_set_no_show_all(snd.err, TRUE);
    gtk_box_pack_end(GTK_BOX(t), snd.err, FALSE, FALSE, 0);
    return t;
}

static GtkWidget *build_recv_tile(void)
{
    GtkWidget *t = card("Receive");
    rcv.dir_btn = button("", NULL, G_CALLBACK(recv_pick_dir), NULL);
    gtk_widget_set_tooltip_text(rcv.dir_btn, "Folders arrive unpacked. Nothing already there is overwritten.");
    busy_track(rcv.dir_btn);
    gtk_box_pack_start(GTK_BOX(t), line("Save in", rcv.dir_btn), FALSE, FALSE, 0);
    rcv.code_box = code_field(&rcv.code);
    gtk_box_pack_start(GTK_BOX(t), rcv.code_box, FALSE, FALSE, 0);
    rcv.addr = gtk_entry_new();
    gtk_entry_set_width_chars(GTK_ENTRY(rcv.addr), 8);
    gtk_entry_set_placeholder_text(GTK_ENTRY(rcv.addr), "Optional: if both of you are behind routers");
    rcv.addr_box = line("Their address", rcv.addr);
    gtk_box_pack_start(GTK_BOX(t), rcv.addr_box, FALSE, FALSE, 0);
    rcv.collect_box = hbox(8);
    rcv.all = gtk_switch_new();
    gtk_switch_set_active(GTK_SWITCH(rcv.all), TRUE);
    gtk_widget_set_valign(rcv.all, GTK_ALIGN_CENTER);
    busy_track(rcv.all);
    GtkWidget *al = label("Collect everything queued, not only the oldest", "muted small");
    gtk_box_pack_start(GTK_BOX(rcv.collect_box), rcv.all, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(rcv.collect_box), al, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(t), rcv.collect_box, FALSE, FALSE, 0);

    GtkWidget *act = hbox(8);
    rcv.wait = button("Wait", "suggested-action", G_CALLBACK(recv_go), NULL);
    rcv.collect = button("Collect", NULL, G_CALLBACK(recv_collect), NULL);
    busy_track(rcv.wait);
    busy_track(rcv.collect);
    gtk_box_pack_end(GTK_BOX(act), rcv.wait, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(act), rcv.collect, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(t), act, FALSE, FALSE, 0);
    rcv.err = label("", "error small");
    gtk_widget_set_no_show_all(rcv.err, TRUE);
    gtk_box_pack_end(GTK_BOX(t), rcv.err, FALSE, FALSE, 0);
    return t;
}

static GtkWidget *build_people(void)
{
    GtkWidget *root = hbox(0);

    GtkWidget *col = vbox(0);
    add_class(col, "people");
    gtk_widget_set_size_request(col, 232, -1);
    pp.any = button("Wait for any contact", NULL, G_CALLBACK(recv_go), GINT_TO_POINTER(1));
    gtk_widget_set_tooltip_text(pp.any, "Receive from whichever paired contact sends first");
    gtk_widget_set_margin_start(pp.any, 10);
    gtk_widget_set_margin_end(pp.any, 10);
    gtk_widget_set_margin_top(pp.any, 12);
    gtk_widget_set_margin_bottom(pp.any, 6);
    busy_track(pp.any);
    gtk_box_pack_start(GTK_BOX(col), pp.any, FALSE, FALSE, 0);
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    pp.list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(pp.list), GTK_SELECTION_BROWSE);
    g_signal_connect(pp.list, "row-selected", G_CALLBACK(on_person), NULL);
    gtk_widget_set_margin_top(pp.list, 6);
    gtk_container_add(GTK_CONTAINER(sw), pp.list);
    gtk_box_pack_start(GTK_BOX(col), sw, TRUE, TRUE, 0);
    GtkWidget *acts = hbox(6);
    gtk_widget_set_margin_start(acts, 10);
    gtk_widget_set_margin_end(acts, 10);
    gtk_widget_set_margin_bottom(acts, 12);
    pp.pair = button("Pair a device", NULL, G_CALLBACK(pair_open), NULL);
    gtk_widget_set_tooltip_text(pp.pair, "Pair once with a code; after that, transfers between you need none");
    GtkWidget *add = button("Add address", "flat small", G_CALLBACK(contact_add), NULL);
    busy_track(pp.pair);
    busy_track(add);
    gtk_box_pack_start(GTK_BOX(acts), pp.pair, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(acts), add, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), acts, FALSE, FALSE, 0);
    GtkWidget *me = vbox(1);
    gtk_widget_set_margin_start(me, 16);
    gtk_widget_set_margin_bottom(me, 14);
    gtk_box_pack_start(GTK_BOX(me), label("This device", "muted small"), FALSE, FALSE, 0);
    pp.me = label("", "mono small");
    gtk_label_set_selectable(GTK_LABEL(pp.me), TRUE);
    gtk_widget_set_can_focus(pp.me, FALSE);
    gtk_widget_set_tooltip_text(pp.me, "Your identity. Paired contacts see the same on their side.");
    gtk_box_pack_start(GTK_BOX(me), pp.me, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), me, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(root), col, FALSE, FALSE, 0);

    GtkWidget *pane = vbox(14);
    gtk_widget_set_margin_start(pane, 22);
    gtk_widget_set_margin_end(pane, 22);
    gtk_widget_set_margin_top(pane, 14);
    gtk_widget_set_margin_bottom(pane, 18);
    GtkWidget *head = vbox(4), *top = hbox(8);
    pp.name = label("", "person");
    gtk_label_set_line_wrap(GTK_LABEL(pp.name), FALSE);
    gtk_label_set_ellipsize(GTK_LABEL(pp.name), PANGO_ELLIPSIZE_END);
    gtk_box_pack_start(GTK_BOX(top), pp.name, TRUE, TRUE, 0);
    pp.remove = button("Remove", "flat", G_CALLBACK(person_remove), NULL);
    pp.edit = button("Edit", "flat", G_CALLBACK(person_edit), NULL);
    busy_track(pp.remove);
    busy_track(pp.edit);
    gtk_widget_set_valign(pp.remove, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(pp.edit, GTK_ALIGN_CENTER);
    gtk_box_pack_end(GTK_BOX(top), pp.remove, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(top), pp.edit, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(head), top, FALSE, FALSE, 0);
    GtkWidget *meta = hbox(8);
    pp.seal = hbox(0);
    add_class(pp.seal, "seal");
    gtk_widget_set_valign(pp.seal, GTK_ALIGN_CENTER);
    pp.state = label("", "small strong");
    gtk_label_set_line_wrap(GTK_LABEL(pp.state), FALSE);
    pp.addr_k = label("Address", "muted small");
    pp.addr = label("", "mono");
    pp.id_k = label("Identity", "muted small");
    pp.id = label("", "mono");
    gtk_box_pack_start(GTK_BOX(meta), pp.seal, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(meta), pp.state, FALSE, FALSE, 0);
    GtkWidget *kv[] = { pp.addr_k, pp.addr, pp.id_k, pp.id };
    for (size_t i = 0; i < G_N_ELEMENTS(kv); i++) {
        gtk_label_set_line_wrap(GTK_LABEL(kv[i]), FALSE);
        if (i % 2) {
            gtk_label_set_selectable(GTK_LABEL(kv[i]), TRUE);
            gtk_widget_set_can_focus(kv[i], FALSE);
        }
        gtk_widget_set_margin_start(kv[i], i % 2 ? 0 : 14);
        gtk_box_pack_start(GTK_BOX(meta), kv[i], FALSE, FALSE, 0);
    }
    gtk_box_pack_start(GTK_BOX(head), meta, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(pane), head, FALSE, FALSE, 0);

    GtkWidget *tiles = hbox(14);
    gtk_box_set_homogeneous(GTK_BOX(tiles), TRUE);
    gtk_box_pack_start(GTK_BOX(tiles), build_send_tile(), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(tiles), build_recv_tile(), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(pane), tiles, FALSE, FALSE, 0);

    GtkWidget *hl = label("History", "tile-title");
    gtk_widget_set_margin_top(hl, 4);
    gtk_box_pack_start(GTK_BOX(pane), hl, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(pane), list_frame(&pp.hist), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(root), pane, TRUE, TRUE, 0);

    static GtkTargetEntry targets[] = { { (char *)"text/uri-list", 0, 0 } };
    gtk_drag_dest_set(pane, GTK_DEST_DEFAULT_ALL, targets, 1, GDK_ACTION_COPY);
    g_signal_connect(pane, "drag-data-received", G_CALLBACK(on_drop), NULL);
    g_signal_connect(pane, "drag-motion", G_CALLBACK(on_drag_motion), NULL);
    g_signal_connect(pane, "drag-leave", G_CALLBACK(on_drag_leave), NULL);
    return root;
}

/* ---------------------------------------------------------------------
 * Contacts and pairing
 * --------------------------------------------------------------------- */
static bool ask_two(const char *title, const char *l1, char *v1, size_t c1, const char *l2, char *v2, size_t c2,
                    const char *ok)
{
    GtkWidget *d = gtk_dialog_new_with_buttons(title, GTK_WINDOW(win), GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
                                               "Cancel", GTK_RESPONSE_CANCEL, ok, GTK_RESPONSE_ACCEPT, NULL);
    add_class(gtk_dialog_get_widget_for_response(GTK_DIALOG(d), GTK_RESPONSE_ACCEPT), "suggested-action");
    gtk_dialog_set_default_response(GTK_DIALOG(d), GTK_RESPONSE_ACCEPT);
    GtkWidget *box = vbox(10), *e1 = NULL, *e2 = NULL;
    gtk_container_set_border_width(GTK_CONTAINER(box), 18);
    if (l1) {
        e1 = gtk_entry_new();
        gtk_entry_set_text(GTK_ENTRY(e1), v1);
        gtk_entry_set_activates_default(GTK_ENTRY(e1), TRUE);
        gtk_box_pack_start(GTK_BOX(box), label(l1, "muted small"), FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(box), e1, FALSE, FALSE, 0);
    }
    if (l2) {
        e2 = gtk_entry_new();
        gtk_entry_set_text(GTK_ENTRY(e2), v2);
        gtk_entry_set_activates_default(GTK_ENTRY(e2), TRUE);
        gtk_widget_set_size_request(e2, 360, -1);
        gtk_box_pack_start(GTK_BOX(box), label(l2, "muted small"), FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(box), e2, FALSE, FALSE, 0);
    }
    gtk_box_pack_start(GTK_BOX(gtk_dialog_get_content_area(GTK_DIALOG(d))), box, TRUE, TRUE, 0);
    gtk_widget_show_all(d);
    bool r = gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT;
    for (int i = 0; r && i < 2; i++) {
        GtkWidget *e = i ? e2 : e1;
        if (!e) continue;
        char *t = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(e))));
        snprintf(i ? v2 : v1, i ? c2 : c1, "%s", t);
        g_free(t);
    }
    gtk_widget_destroy(d);
    return r;
}

static void contact_edit(GtkButton *b, gpointer d)
{
    (void)b;
    if (busy_op != OP_NONE) return;
    mpcp_contact_t *c = contact_find(d);
    if (!c) return;
    char name[ALIAS_LEN] = "", addr[200] = "";
    g_strlcpy(name, c->alias, sizeof(name));
    if (c->host[0]) dt3_hostport(c->host, c->port, addr, sizeof(addr));
    for (;;) {
        if (!ask_two("Edit contact", "Name", name, sizeof(name), "Address (IP or hostname, optional :port)", addr,
                     sizeof(addr), "Save"))
            return;
        mpcp_contact_t *other = contact_find(name);
        mpcp_contact_t tmp = *c;
        bool ok = contact_alias_ok(name) && (!other || other == c) && (!addr[0] || dt3_contact_set_addr(&tmp, addr, 10000));
        if (ok) {
            if (!addr[0]) tmp.host[0] = '\0';
            snprintf(tmp.alias, sizeof(tmp.alias), "%s", name);
            if (!strcmp(pp.alias, c->alias)) g_strlcpy(pp.alias, name, sizeof(pp.alias));
            *c = tmp;
            sodium_memzero(&tmp, sizeof(tmp));
            if (contacts_save() != MPCP_OK) message(GTK_MESSAGE_ERROR, "Could not save the contacts file", NULL);
            break;
        }
        sodium_memzero(&tmp, sizeof(tmp));
        message(GTK_MESSAGE_WARNING, "Check the name and address",
                "Names: letters, digits, - _ . (and not already used). Addresses: 192.168.1.20, host.example, "
                "[2001:db8::7]:10000");
    }
    refresh_all();
}

static void contact_remove(GtkButton *b, gpointer d)
{
    (void)b;
    if (busy_op != OP_NONE) return;
    char q[200];
    snprintf(q, sizeof(q), "Remove %s?", (const char *)d);
    if (!confirm(q, "Their pairing keys are deleted. You can pair again later.", "Remove", true)) return;
    for (int i = 0; i < contact_count; i++) {
        if (strcmp(contacts[i].alias, d)) continue;
        contacts[i] = contacts[--contact_count];
        sodium_memzero(&contacts[contact_count], sizeof(contacts[0]));
        break;
    }
    if (contacts_save() != MPCP_OK) message(GTK_MESSAGE_ERROR, "Could not save the contacts file", NULL);
    refresh_all();
}

static void contact_add(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    char name[ALIAS_LEN] = "", addr[200] = "";
    for (;;) {
        if (!ask_two("Add an address", "Name", name, sizeof(name), "Address (IP or hostname, optional :port)", addr,
                     sizeof(addr), "Add"))
            return;
        mpcp_contact_t c;
        memset(&c, 0, sizeof(c));
        if (contact_alias_ok(name) && !contact_find(name) && contact_count < MAX_CONTACTS &&
            dt3_contact_set_addr(&c, addr, 10000)) {
            snprintf(c.alias, sizeof(c.alias), "%s", name);
            contacts[contact_count++] = c;
            g_strlcpy(pp.alias, name, sizeof(pp.alias));
            pp.chosen = true;
            if (contacts_save() != MPCP_OK) message(GTK_MESSAGE_ERROR, "Could not save the contacts file", NULL);
            break;
        }
        message(GTK_MESSAGE_WARNING, "Check the name and address",
                "Names: letters, digits, - _ . (and not already used). Addresses: 192.168.1.20, host.example, "
                "[2001:db8::7]:10000");
    }
    refresh_all();
}

/* pairing window */
static struct {
    GtkWidget *win, *stack, *code_lbl, *show_addr, *code_entry, *join_addr, *wait_lbl, *wait_err, *wait_back, *spin;
    GtkWidget *fp_lbl, *safety_lbl, *name, *addr, *save_err;
    char code[256];
    bool inviter, have;
    dt3_pairing_t P;
    dt3_addr_t seen;
} pr;

static void pair_close(void)
{
    if (pr.win) gtk_widget_destroy(pr.win);
}

static void pair_destroyed(GtkWidget *w, gpointer d)
{
    (void)w;
    (void)d;
    if (busy_op == OP_PAIR) on_cancel(NULL, NULL);
    sodium_memzero(&pr.P, sizeof(pr.P));
    sodium_memzero(pr.code, sizeof(pr.code));
    memset(&pr, 0, sizeof(pr));
}

static void pair_begin(bool inviter, const char *code, const char *addr)
{
    job_t *j = g_new0(job_t, 1);
    j->op = OP_PAIR;
    j->inviter = inviter;
    snprintf(j->peer, sizeof(j->peer), "%s", addr);
    snprintf(g_cfg.psk, sizeof(g_cfg.psk), "%s", code);
    g_cfg.psk_len = strlen(code);
    pr.inviter = inviter;
    label_text(pr.wait_lbl, inviter ? "Waiting for the other device..."
                                                       : "Connecting to the other device...");
    label_text(pr.wait_err, "");
    gtk_widget_hide(pr.wait_back);
    gtk_spinner_start(GTK_SPINNER(pr.spin));
    gtk_stack_set_visible_child_name(GTK_STACK(pr.stack), "wait");
    start_job(j);
    sodium_memzero(g_cfg.psk, sizeof(g_cfg.psk));
    g_cfg.psk_len = 0;
}

static void pair_show_start(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    char *a = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(pr.show_addr))));
    pair_begin(true, pr.code, a);
    g_free(a);
}

static void pair_join_start(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    const char *why = NULL;
    char code[256];
    bool ok = code_ok(GTK_ENTRY(pr.code_entry), code, sizeof(code), &why);
    char *a = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(pr.join_addr))));
    if (ok && !a[0]) {
        ok = false;
        why = "Enter the other device's address (shown on its screen).";
    }
    if (ok) pair_begin(false, code, a);
    else message(GTK_MESSAGE_WARNING, why, NULL);
    sodium_memzero(code, sizeof(code));
    g_free(a);
}

static void pair_choose(GtkButton *b, gpointer which)
{
    (void)b;
    if (which) {
        if (mpcp_generate_psk(pr.code, sizeof(pr.code)) != MPCP_OK) return;
        label_text(pr.code_lbl, pr.code);
        gtk_stack_set_visible_child_name(GTK_STACK(pr.stack), "show");
    } else {
        gtk_stack_set_visible_child_name(GTK_STACK(pr.stack), "join");
    }
}

static void pair_copy_code(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    copy_text(pr.code);
}

static void pair_back(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    gtk_stack_set_visible_child_name(GTK_STACK(pr.stack), "choose");
}

static void pair_save(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    if (!pr.have) return;
    char *name = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(pr.name))));
    char *addr = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(pr.addr))));
    const char *why = NULL;
    contacts_load();
    if (!contact_alias_ok(name)) why = "Name: letters, digits, - _ . only.";
    else if (contact_find(name) && !confirm("Replace the contact with that name?", NULL, "Replace", true))
        why = "Choose another name.";
    else {
        int rc = dt3_pair_store(&g_cfg, name, addr, &pr.P, &pr.seen, pr.inviter);
        if (rc == MPCP_ERR_PARAM) why = "Cannot use that address (e.g. 192.168.1.20 or [2001:db8::7]:10000).";
        else if (rc != MPCP_OK) why = "Could not save the contacts file.";
    }
    label_text(pr.save_err, why ? why : "");
    if (!why) {
        char m[200];
        snprintf(m, sizeof(m), "Paired with %s", name);
        status_set(NULL, m, "Transfers between you now need no code.");
        g_strlcpy(pp.alias, name, sizeof(pp.alias));
        pp.chosen = true;
        pair_close();
        contacts_load();
        refresh_all();
    }
    g_free(name);
    g_free(addr);
}

static void pair_reject(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    status_set("error", "Not paired", "The safety codes differed: pair again, only over a channel you trust.");
    pair_close();
}

static void pair_finished(job_t *j)
{
    if (!pr.win) {
        sodium_memzero(&j->P, sizeof(j->P));
        return;
    }
    gtk_spinner_stop(GTK_SPINNER(pr.spin));
    if (j->rc != MPCP_OK) {
        label_text(pr.wait_lbl, "Pairing did not complete");
        label_text(pr.wait_err, cancel_wanted ? "Stopped." : mpcp_strerror((mpcp_err_t)j->rc));
        gtk_widget_show(pr.wait_back);
        return;
    }
    pr.P = j->P;
    pr.seen = j->seen;
    pr.have = true;
    char fp[20], def[128];
    dt3_id_fp(pr.P.pk, fp);
    label_text(pr.safety_lbl, pr.P.code);
    char t[80];
    snprintf(t, sizeof(t), "Their identity: %s", fp);
    label_text(pr.fp_lbl, t);
    dt3_pair_default_addr(&pr.P, &pr.seen, def, sizeof(def));
    gtk_entry_set_text(GTK_ENTRY(pr.addr), def);
    gtk_stack_set_visible_child_name(GTK_STACK(pr.stack), "confirm");
    gtk_widget_grab_focus(pr.name);
}

static GtkWidget *pair_page(const char *title, const char *text)
{
    GtkWidget *p = vbox(12);
    gtk_container_set_border_width(GTK_CONTAINER(p), 24);
    gtk_box_pack_start(GTK_BOX(p), label(title, "h1"), FALSE, FALSE, 0);
    if (text) {
        GtkWidget *t = label(text, "muted");
        gtk_label_set_max_width_chars(GTK_LABEL(t), 58);
        gtk_box_pack_start(GTK_BOX(p), t, FALSE, FALSE, 0);
    }
    return p;
}

static void pair_open(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    if (busy_op != OP_NONE || pr.win) return;
    pr.win = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_transient_for(GTK_WINDOW(pr.win), GTK_WINDOW(win));
    gtk_window_set_modal(GTK_WINDOW(pr.win), TRUE);
    gtk_window_set_destroy_with_parent(GTK_WINDOW(pr.win), TRUE);
    gtk_window_set_default_size(GTK_WINDOW(pr.win), 520, -1);
    gtk_window_set_resizable(GTK_WINDOW(pr.win), FALSE);
    gtk_window_set_position(GTK_WINDOW(pr.win), GTK_WIN_POS_CENTER_ON_PARENT);
    GtkWidget *hb = gtk_header_bar_new();
    gtk_header_bar_set_title(GTK_HEADER_BAR(hb), "Pair a device");
    gtk_header_bar_set_show_close_button(GTK_HEADER_BAR(hb), TRUE);
    gtk_window_set_titlebar(GTK_WINDOW(pr.win), hb);
    g_signal_connect(pr.win, "destroy", G_CALLBACK(pair_destroyed), NULL);
    pr.stack = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(pr.stack), GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_vhomogeneous(GTK_STACK(pr.stack), FALSE);
    gtk_stack_set_interpolate_size(GTK_STACK(pr.stack), TRUE);

    GtkWidget *p = pair_page("Pair once, send without codes",
                             "Pairing exchanges identity keys between two devices over a one-time code. Do it "
                             "once; after that, transfers between you need no code. One side shows a code, "
                             "the other types it in.");
    GtkWidget *two = hbox(10);
    gtk_box_set_homogeneous(GTK_BOX(two), TRUE);
    gtk_box_pack_start(GTK_BOX(two), button("Show a code", "suggested-action", G_CALLBACK(pair_choose), GINT_TO_POINTER(1)),
                       TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(two), button("Enter a code", NULL, G_CALLBACK(pair_choose), NULL), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(p), two, FALSE, FALSE, 8);
    gtk_stack_add_named(GTK_STACK(pr.stack), p, "choose");

    p = pair_page("Your pairing code", "Type this on the other device (or send it over a secure messenger). It works once.");
    pr.code_lbl = label("", "bigcode");
    gtk_label_set_selectable(GTK_LABEL(pr.code_lbl), TRUE);
    gtk_box_pack_start(GTK_BOX(p), pr.code_lbl, FALSE, FALSE, 6);
    GtkWidget *cp = button("Copy code", NULL, G_CALLBACK(pair_copy_code), NULL);
    gtk_widget_set_halign(cp, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(p), cp, FALSE, FALSE, 0);
    pr.show_addr = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(pr.show_addr), "Their address - only if you are both behind NAT");
    gtk_box_pack_start(GTK_BOX(p), pr.show_addr, FALSE, FALSE, 6);
    GtkWidget *row = hbox(8);
    gtk_box_pack_start(GTK_BOX(row), button("Back", "flat", G_CALLBACK(pair_back), NULL), FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(row), button("Start", "suggested-action", G_CALLBACK(pair_show_start), NULL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(p), row, FALSE, FALSE, 6);
    gtk_stack_add_named(GTK_STACK(pr.stack), p, "show");

    p = pair_page("Enter the code", "Type the code shown on the other device, and its address (also shown there).");
    pr.code_entry = gtk_entry_new();
    add_class(pr.code_entry, "code");
    gtk_entry_set_placeholder_text(GTK_ENTRY(pr.code_entry), "Pairing code");
    pr.join_addr = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(pr.join_addr), "Other device's address, e.g. 192.168.1.20");
    gtk_box_pack_start(GTK_BOX(p), pr.code_entry, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(p), pr.join_addr, FALSE, FALSE, 0);
    row = hbox(8);
    gtk_box_pack_start(GTK_BOX(row), button("Back", "flat", G_CALLBACK(pair_back), NULL), FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(row), button("Connect", "suggested-action", G_CALLBACK(pair_join_start), NULL), FALSE,
                     FALSE, 0);
    gtk_box_pack_start(GTK_BOX(p), row, FALSE, FALSE, 6);
    gtk_stack_add_named(GTK_STACK(pr.stack), p, "join");

    p = pair_page("Connecting", NULL);
    row = hbox(12);
    pr.spin = gtk_spinner_new();
    pr.wait_lbl = label("", NULL);
    gtk_box_pack_start(GTK_BOX(row), pr.spin, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), pr.wait_lbl, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(p), row, FALSE, FALSE, 0);
    pr.wait_err = label("", "error");
    gtk_box_pack_start(GTK_BOX(p), pr.wait_err, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(p), label("Your addresses are shown at the bottom of the main window.", "muted small"),
                       FALSE, FALSE, 0);
    pr.wait_back = button("Back", NULL, G_CALLBACK(pair_back), NULL);
    gtk_widget_set_halign(pr.wait_back, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(p), pr.wait_back, FALSE, FALSE, 0);
    gtk_stack_add_named(GTK_STACK(pr.stack), p, "wait");

    p = pair_page("Compare the safety code", "It must be the same on both screens. If it differs, someone is in between: "
                                             "do not save.");
    pr.safety_lbl = label("", "bigcode");
    pr.fp_lbl = label("", "muted small");
    gtk_box_pack_start(GTK_BOX(p), pr.safety_lbl, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(p), pr.fp_lbl, FALSE, FALSE, 0);
    pr.name = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(pr.name), "Name for this contact, e.g. alice-laptop");
    pr.addr = gtk_entry_new();
    gtk_box_pack_start(GTK_BOX(p), field("Name", NULL, pr.name), FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(p), field("Address", "Where to reach them (a dynamic-DNS name also works)", pr.addr),
                       FALSE, FALSE, 0);
    pr.save_err = label("", "error");
    gtk_box_pack_start(GTK_BOX(p), pr.save_err, FALSE, FALSE, 0);
    row = hbox(8);
    gtk_box_pack_start(GTK_BOX(row), button("Codes differ", "destructive-action", G_CALLBACK(pair_reject), NULL), FALSE,
                       FALSE, 0);
    gtk_box_pack_end(GTK_BOX(row), button("Same code - save", "suggested-action", G_CALLBACK(pair_save), NULL), FALSE,
                     FALSE, 0);
    gtk_box_pack_start(GTK_BOX(p), row, FALSE, FALSE, 6);
    gtk_stack_add_named(GTK_STACK(pr.stack), p, "confirm");

    gtk_container_add(GTK_CONTAINER(pr.win), pr.stack);
    gtk_widget_show_all(pr.win);
    gtk_widget_hide(pr.wait_back);
    gtk_stack_set_visible_child_name(GTK_STACK(pr.stack), "choose");
}

/* ---------------------------------------------------------------------
 * Server mode
 * --------------------------------------------------------------------- */
static void server_toggle(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    if (busy_op == OP_SERVER) {
        on_cancel(NULL, NULL);
        return;
    }
    mpcp_contact_t *list[MAX_CONTACTS];
    if (dt3_paired_list(list, true) == 0) {
        message(GTK_MESSAGE_INFO, "Pair a device first",
                "The server only lets in paired contacts, from the address stored for them.");
        return;
    }
    job_t *j = g_new0(job_t, 1);
    j->op = OP_SERVER;
    start_job(j);
}

static void server_open(GtkButton *b, gpointer box)
{
    (void)b;
    char p[700];
    snprintf(p, sizeof(p), "%s/%s", g_cfg.server_dir, (const char *)box);
    (void)mkdir_p(p);
    open_folder(p);
}

/* ---------------------------------------------------------------------
 * Outbox: what a paired contact collects from this server (their Receive
 * page, "Collect from ...").  Queued items are copies, made on a thread of
 * their own so files can be added while the server runs.
 * --------------------------------------------------------------------- */
typedef struct {
    char name[256];
    bool dir;
    uint64_t size;
    time_t when;
} ob_item_t;

#define OB_MAX 500

static struct {
    GtkWidget *card, *who, *list, *add_file, *add_dir, *copy_row, *copy_lbl, *err, *sent;
    GFileMonitor *mon;
    char watched[PATH_MAX];
    guint later;
    char alias[ALIAS_LEN];
    ob_item_t *items;
    int n;
} ob;

struct ob_copy {
    GPtrArray *src;     /* paths to queue, '/'-separated */
    mpcp_config_t cfg;  /* settings snapshot: the log file */
    char alias[ALIAS_LEN];
    char dir[PATH_MAX]; /* outbox/<alias> */
    GThread *thread;
    GMutex mu; /* guards the fields below */
    char cur[256];
    uint64_t done, total;
    char err[400];
    bool finished;
};

static gint ob_copy_stop;

static void ob_dir(const char *alias, char *out, size_t cap)
{
    dt3_server_dirs(&g_cfg, alias, "outbox", out, cap);
}

static void ob_error(const char *text)
{
    label_text(ob.err, text ? text : "");
    gtk_widget_set_visible(ob.err, text && *text);
}

/* A symbolic link or junction: never followed or copied, and removing one
 * removes only the link. */
static bool ob_is_link(const char *path, const GStatBuf *st)
{
#ifdef _WIN32
    (void)st;
    bool link = false;
    wchar_t *w = g_utf8_to_utf16(path, -1, NULL, NULL, NULL);
    WIN32_FIND_DATAW fd;
    HANDLE h = w ? FindFirstFileW(w, &fd) : INVALID_HANDLE_VALUE;
    if (h != INVALID_HANDLE_VALUE) {
        link = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
               (fd.dwReserved0 == IO_REPARSE_TAG_SYMLINK || fd.dwReserved0 == IO_REPARSE_TAG_MOUNT_POINT);
        FindClose(h);
    }
    g_free(w);
    return link;
#else
    (void)path;
    return S_ISLNK(st->st_mode);
#endif
}

/* Delete a file or a whole folder. */
static bool ob_rm_tree(const char *path, int depth)
{
    GStatBuf st;
    if (g_lstat(path, &st) != 0) return errno == ENOENT;
    if (S_ISDIR(st.st_mode) && !ob_is_link(path, &st) && depth < 64) {
        GDir *d = g_dir_open(path, 0, NULL);
        if (d) {
            const char *nm;
            while ((nm = g_dir_read_name(d)) != NULL) {
                char *p = g_build_path("/", path, nm, NULL);
                (void)ob_rm_tree(p, depth + 1);
                g_free(p);
            }
            g_dir_close(d);
        }
        return g_rmdir(path) == 0;
    }
    return g_remove(path) == 0;
}

static bool ob_fail(ob_copy_t *c, const char *fmt, ...) G_GNUC_PRINTF(2, 3);
static bool ob_fail(ob_copy_t *c, const char *fmt, ...)
{
    g_mutex_lock(&c->mu);
    if (!c->err[0]) {
        va_list ap;
        va_start(ap, fmt);
        g_vsnprintf(c->err, sizeof(c->err), fmt, ap);
        va_end(ap);
    }
    g_mutex_unlock(&c->mu);
    return false;
}

/* Bytes that copying path writes: links and special files are skipped,
 * as in folder sends. */
static uint64_t ob_tree_size(const char *path, int depth)
{
    GStatBuf st;
    if (g_stat(path, &st) != 0) return 0;
    if (S_ISREG(st.st_mode)) return (uint64_t)st.st_size;
    if (!S_ISDIR(st.st_mode) || depth >= 64) return 0;
    GDir *d = g_dir_open(path, 0, NULL);
    if (!d) return 0;
    uint64_t n = 0;
    const char *nm;
    while ((nm = g_dir_read_name(d)) != NULL && !g_atomic_int_get(&ob_copy_stop)) {
        char *p = g_build_path("/", path, nm, NULL);
        GStatBuf ls;
        if (g_lstat(p, &ls) == 0 && !ob_is_link(p, &ls)) n += ob_tree_size(p, depth + 1);
        g_free(p);
    }
    g_dir_close(d);
    return n;
}

static bool ob_copy_file(ob_copy_t *c, const char *src, const char *dst)
{
    FILE *in = g_fopen(src, "rb");
    if (!in) return ob_fail(c, "Cannot read %s", src);
    FILE *out = g_fopen(dst, "wb");
    if (!out) {
        fclose(in);
        return ob_fail(c, "Cannot write into the outbox: %s", g_strerror(errno));
    }
    enum { CHUNK = 1 << 20 };
    char *buf = g_malloc(CHUNK);
    bool ok = true;
    size_t n;
    while (ok && (n = fread(buf, 1, CHUNK, in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) ok = ob_fail(c, "Cannot write into the outbox - is the disk full?");
        g_mutex_lock(&c->mu);
        c->done += n;
        g_mutex_unlock(&c->mu);
        if (g_atomic_int_get(&ob_copy_stop)) ok = false;
    }
    if (ok && ferror(in)) ok = ob_fail(c, "Cannot read %s", src);
    g_free(buf);
    fclose(in);
    if (fclose(out) != 0 && ok) ok = ob_fail(c, "Cannot write into the outbox - is the disk full?");
    return ok;
}

static bool ob_copy_tree(ob_copy_t *c, const char *src, const char *dst, int depth)
{
    GStatBuf st;
    if (g_stat(src, &st) != 0) return ob_fail(c, "Cannot read %s", src);
    if (S_ISREG(st.st_mode)) return ob_copy_file(c, src, dst);
    if (!S_ISDIR(st.st_mode) || depth >= 64) return true;
    if (g_mkdir(dst, 0755) != 0) return ob_fail(c, "Cannot write into the outbox: %s", g_strerror(errno));
    GDir *d = g_dir_open(src, 0, NULL);
    if (!d) return ob_fail(c, "Cannot read %s", src);
    bool ok = true;
    const char *nm;
    while (ok && (nm = g_dir_read_name(d)) != NULL) {
        char *sp = g_build_path("/", src, nm, NULL), *dp = g_build_path("/", dst, nm, NULL);
        GStatBuf ls;
        if (g_lstat(sp, &ls) == 0 && !ob_is_link(sp, &ls)) ok = ob_copy_tree(c, sp, dp, depth + 1);
        g_free(sp);
        g_free(dp);
        if (g_atomic_int_get(&ob_copy_stop)) ok = false;
    }
    g_dir_close(d);
    return ok;
}

/* Each item is copied under a hidden name (the server skips those), then
 * renamed into the queue in one step: the server never sends half a copy. */
static gpointer ob_copy_thread(gpointer data)
{
    ob_copy_t *c = data;
    uint64_t total = 0;
    for (guint i = 0; i < c->src->len; i++) total += ob_tree_size(g_ptr_array_index(c->src, i), 0);
    g_mutex_lock(&c->mu);
    c->total = total;
    g_mutex_unlock(&c->mu);
    for (guint i = 0; i < c->src->len && !g_atomic_int_get(&ob_copy_stop); i++) {
        const char *src = g_ptr_array_index(c->src, i);
        char *base = g_path_get_basename(src);
        const char *b = base;
        while (*b == '.') b++; /* hidden names are never served; receivers drop the dots anyway */
        if (!*b || strchr(b, '/') || strchr(b, '\\')) b = "file";
        g_mutex_lock(&c->mu);
        g_strlcpy(c->cur, b, sizeof(c->cur));
        uint64_t before = c->done;
        g_mutex_unlock(&c->mu);
        char *tmp = g_strdup_printf("%s/.queueing-%s", c->dir, b);
        (void)ob_rm_tree(tmp, 0); /* left over from an interrupted copy */
        char dest[PATH_MAX];
        bool ok = ob_copy_tree(c, src, tmp, 0);
        if (ok) {
            dt3_pick_path(c->dir, b, "", "\x01", dest, sizeof(dest));
            if (g_rename(tmp, dest) != 0) ok = ob_fail(c, "Cannot add %s to the outbox: %s", b, g_strerror(errno));
        }
        if (ok) {
            (void)g_utime(dest, NULL); /* the queue goes by time: last in, last out */
            dt3_xfer_t x;
            memset(&x, 0, sizeof(x));
            const char *dn = strrchr(dest, '/');
            g_strlcpy(x.name, dn ? dn + 1 : dest, sizeof(x.name));
            g_mutex_lock(&c->mu);
            x.size = c->done - before;
            g_mutex_unlock(&c->mu);
            x.tar = g_file_test(dest, G_FILE_TEST_IS_DIR);
            dt3_log(&c->cfg, "QUEUE", c->alias, NULL, NULL, &x, MPCP_OK, "added to the outbox");
        } else {
            (void)ob_rm_tree(tmp, 0);
        }
        g_free(tmp);
        g_free(base);
        if (!ok) break;
    }
    g_mutex_lock(&c->mu);
    c->finished = true;
    g_mutex_unlock(&c->mu);
    return NULL;
}

static void ob_set_copying(bool on)
{
    gtk_widget_set_visible(ob.copy_row, on);
    gtk_widget_set_sensitive(ob.who, !on);
    gtk_widget_set_sensitive(ob.add_file, !on && ob.alias[0]);
    gtk_widget_set_sensitive(ob.add_dir, !on && ob.alias[0]);
}

static gboolean ob_copy_tick(gpointer d)
{
    (void)d;
    ob_copy_t *c = ob_copy;
    char err[400], *t;
    g_mutex_lock(&c->mu);
    bool fin = c->finished;
    int pct = c->total ? (int)(c->done * 100 / c->total) : 0;
    if (c->cur[0]) t = g_strdup_printf("Copying %s into the outbox...  %d%%", c->cur, pct > 100 ? 100 : pct);
    else t = g_strdup("Preparing...");
    g_strlcpy(err, c->err, sizeof(err));
    g_mutex_unlock(&c->mu);
    label_text(ob.copy_lbl, t);
    g_free(t);
    if (!fin) return G_SOURCE_CONTINUE;
    g_thread_join(c->thread);
    g_ptr_array_unref(c->src);
    g_mutex_clear(&c->mu);
    g_free(c);
    ob_copy = NULL;
    ob_error(g_atomic_int_get(&ob_copy_stop) ? "" : err);
    ob_set_copying(false);
    outbox_list();
    server_refresh();
    if (quit_after_job && busy_op == OP_NONE) g_application_quit(g_application_get_default());
    return G_SOURCE_REMOVE;
}

/* a lies inside b, or is b. */
static bool ob_inside(const char *a, const char *b)
{
    size_t n = strlen(b);
#ifdef _WIN32
    bool same = g_ascii_strncasecmp(a, b, n) == 0;
#else
    bool same = strncmp(a, b, n) == 0;
#endif
    return same && (a[n] == '\0' || a[n] == '/' || (n && b[n - 1] == '/'));
}

/* Queue copies of paths (taken over) for the selected contact. */
static void ob_queue(GPtrArray *paths)
{
    const char *why = NULL;
    char dir[PATH_MAX], rd[PATH_MAX], rs[PATH_MAX];
    if (!ob.alias[0]) why = "Pair a device first.";
    else if (ob_copy) why = "Wait until the copy in progress is done.";
    else {
        ob_dir(ob.alias, dir, sizeof(dir));
        if (!realpath(dir, rd)) g_strlcpy(rd, dir, sizeof(rd));
        for (guint i = 0; i < paths->len && !why; i++) {
            char *p = g_ptr_array_index(paths, i);
#ifdef _WIN32
            dt_slashes(p);
#endif
            if (!realpath(p, rs)) why = "Cannot read that.";
            else if (ob_inside(rd, rs)) why = "That folder holds the outbox itself.";
            else if (ob_inside(rs, rd)) why = "That is in the outbox already.";
        }
    }
    ob_error(why ? why : "");
    if (why || !paths->len) {
        g_ptr_array_unref(paths);
        return;
    }
    ob_copy_t *c = g_new0(ob_copy_t, 1);
    c->src = paths;
    c->cfg = g_cfg;
    g_strlcpy(c->alias, ob.alias, sizeof(c->alias));
    g_strlcpy(c->dir, dir, sizeof(c->dir));
    g_mutex_init(&c->mu);
    g_atomic_int_set(&ob_copy_stop, 0);
    ob_copy = c;
    label_text(ob.copy_lbl, "Preparing...");
    ob_set_copying(true);
    c->thread = g_thread_new("outbox", ob_copy_thread, c);
    g_timeout_add(200, ob_copy_tick, NULL);
}

static void ob_add(GtkButton *b, gpointer folder)
{
    (void)b;
    GtkFileChooserNative *n = gtk_file_chooser_native_new(
        folder ? "Add folders to the outbox" : "Add files to the outbox", GTK_WINDOW(win),
        folder ? GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER : GTK_FILE_CHOOSER_ACTION_OPEN, "_Add", "_Cancel");
    gtk_file_chooser_set_select_multiple(GTK_FILE_CHOOSER(n), TRUE);
    gtk_file_chooser_set_current_folder(GTK_FILE_CHOOSER(n), g_get_home_dir());
    GPtrArray *paths = g_ptr_array_new_with_free_func(g_free);
    if (gtk_native_dialog_run(GTK_NATIVE_DIALOG(n)) == GTK_RESPONSE_ACCEPT) {
        GSList *l = gtk_file_chooser_get_filenames(GTK_FILE_CHOOSER(n));
        for (GSList *i = l; i; i = i->next) g_ptr_array_add(paths, i->data);
        g_slist_free(l);
    }
    g_object_unref(n);
    ob_queue(paths);
}

static void ob_drop(GtkWidget *w, GdkDragContext *ctx, gint x, gint y, GtkSelectionData *data, guint info,
                    guint time, gpointer d)
{
    (void)w;
    (void)x;
    (void)y;
    (void)info;
    (void)d;
    char **uris = gtk_selection_data_get_uris(data);
    GPtrArray *paths = g_ptr_array_new_with_free_func(g_free);
    for (char **u = uris; u && *u; u++) {
        char *p = g_filename_from_uri(*u, NULL, NULL);
        if (p) g_ptr_array_add(paths, p);
    }
    g_strfreev(uris);
    gtk_drag_finish(ctx, TRUE, FALSE, time);
    ob_queue(paths);
}

static void ob_stop(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    g_atomic_int_set(&ob_copy_stop, 1);
}

static void ob_open(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    if (!ob.alias[0]) return;
    char dir[PATH_MAX];
    ob_dir(ob.alias, dir, sizeof(dir));
    open_folder(dir);
}

static void ob_remove(GtkButton *b, gpointer d)
{
    (void)b;
    int i = GPOINTER_TO_INT(d);
    if (i < 0 || i >= ob.n) return;
    ob_item_t it = ob.items[i]; /* the list can be rebuilt while the dialog is open */
    char alias[ALIAS_LEN], dir[PATH_MAX], q[400];
    g_strlcpy(alias, ob.alias, sizeof(alias));
    ob_dir(alias, dir, sizeof(dir));
    char *path = g_build_path("/", dir, it.name, NULL);
    snprintf(q, sizeof(q), "Remove %s from the outbox?", it.name);
    char *t = g_strdup_printf("%s will not get it. It goes to the Trash.", alias);
    bool yes = confirm(q, t, "Remove", true);
    g_free(t);
    if (yes) {
        GFile *f = g_file_new_for_path(path);
        bool gone = g_file_trash(f, NULL, NULL);
        g_object_unref(f);
        if (!gone && g_file_test(path, G_FILE_TEST_EXISTS) &&
            confirm("Delete it for good?", "It cannot go to the Trash here.", "Delete", true))
            gone = ob_rm_tree(path, 0);
        if (gone) {
            dt3_xfer_t x;
            memset(&x, 0, sizeof(x));
            g_strlcpy(x.name, it.name, sizeof(x.name));
            x.size = it.dir ? 0 : it.size;
            dt3_log(&g_cfg, "UNQUEUE", alias, NULL, NULL, &x, MPCP_OK, "removed from the outbox");
            ob_error("");
        } else if (g_file_test(path, G_FILE_TEST_EXISTS)) {
            ob_error("Could not remove it. It may be on its way to them right now.");
        }
    }
    g_free(path);
    outbox_list();
    server_refresh();
}

static int ob_cmp(const void *a, const void *b)
{
    const ob_item_t *x = a, *y = b;
    if (x->when != y->when) return x->when < y->when ? -1 : 1;
    return strcmp(x->name, y->name);
}

/* One contact's queue in the order the server sends it: the same choice
 * as dt3_outbox_next().  items may be NULL to count only; *sent counts what
 * was collected already. */
static int ob_scan(const char *dir, ob_item_t *items, int cap, int *sent)
{
    int n = 0;
    if (sent) *sent = 0;
    GDir *d = g_dir_open(dir, 0, NULL);
    if (!d) return 0;
    const char *nm;
    while ((nm = g_dir_read_name(d)) != NULL) {
        size_t l = strlen(nm);
        char *p = g_build_path("/", dir, nm, NULL);
        GStatBuf st;
        bool ok = g_lstat(p, &st) == 0 && !ob_is_link(p, &st);
        if (ok && !strcmp(nm, "sent")) {
            GDir *s = sent ? g_dir_open(p, 0, NULL) : NULL;
            for (const char *e; s && (e = g_dir_read_name(s)) != NULL;) *sent += e[0] != '.';
            if (s) g_dir_close(s);
        } else if (ok && nm[0] != '.' && !(l > 7 && !strcmp(nm + l - 7, ".dtpart")) &&
                   (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode)) && n < cap) {
            if (items) {
                g_strlcpy(items[n].name, nm, sizeof(items[n].name));
                items[n].dir = S_ISDIR(st.st_mode);
                items[n].size = (uint64_t)st.st_size;
                items[n].when = (time_t)st.st_mtime;
            }
            n++;
        }
        g_free(p);
    }
    g_dir_close(d);
    if (items) qsort(items, (size_t)n, sizeof(*items), ob_cmp);
    return n;
}

static void outbox_list(void)
{
    if (!ob.list) return;
    clear_list(ob.list);
    int sent = 0;
    ob.n = 0;
    if (ob.alias[0]) {
        char dir[PATH_MAX];
        ob_dir(ob.alias, dir, sizeof(dir));
        ob.n = ob_scan(dir, ob.items, OB_MAX, &sent);
    }
    if (!ob.alias[0]) list_empty(ob.list, "Pair a device first: only paired contacts with an address can collect.");
    else if (ob.n == 0) list_empty(ob.list, "Nothing queued. Add files, or drop them here.");
    for (int i = 0; i < ob.n; i++) {
        const ob_item_t *it = &ob.items[i];
        GtkWidget *row = gtk_list_box_row_new(), *h = hbox(12), *txt = vbox(3), *top = hbox(8);
        gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
        GtkWidget *nm = label(it->name, "strong");
        gtk_label_set_ellipsize(GTK_LABEL(nm), PANGO_ELLIPSIZE_MIDDLE);
        gtk_label_set_line_wrap(GTK_LABEL(nm), FALSE);
        gtk_box_pack_start(GTK_BOX(top), nm, FALSE, FALSE, 0);
        if (i == 0) gtk_box_pack_start(GTK_BOX(top), badge("next", NULL), FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(txt), top, FALSE, FALSE, 0);
        char sz[32] = "folder", line[160];
        if (!it->dir) human_size(it->size, sz, sizeof(sz));
        GDateTime *dt = g_date_time_new_from_unix_local((gint64)it->when);
        char *f = dt ? g_date_time_format(dt, "%Y-%m-%d %H:%M") : NULL;
        snprintf(line, sizeof(line), "%s  ·  added %s", sz, f ? f : "");
        g_free(f);
        if (dt) g_date_time_unref(dt);
        gtk_box_pack_start(GTK_BOX(txt), label(line, "muted small"), FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(h), txt, TRUE, TRUE, 0);
        GtkWidget *rm = button("Remove", "flat", G_CALLBACK(ob_remove), GINT_TO_POINTER(i));
        gtk_widget_set_valign(rm, GTK_ALIGN_CENTER);
        gtk_box_pack_end(GTK_BOX(h), rm, FALSE, FALSE, 0);
        gtk_container_add(GTK_CONTAINER(row), h);
        gtk_list_box_insert(GTK_LIST_BOX(ob.list), row, -1);
    }
    gtk_widget_show_all(ob.list);
    char *t = sent ? g_strdup_printf("%d already collected (kept in sent/)", sent) : g_strdup("");
    label_text(ob.sent, t);
    g_free(t);
}

static gboolean ob_later(gpointer d)
{
    (void)d;
    ob.later = 0;
    outbox_list();
    server_refresh();
    return G_SOURCE_REMOVE;
}

/* Something changed in the watched outbox: the server sent an item, or
 * files were added in a file manager.  Hidden names are copies in
 * progress; only their final rename matters. */
static void ob_changed(GFileMonitor *m, GFile *f, GFile *other, GFileMonitorEvent ev, gpointer d)
{
    (void)m;
    (void)ev;
    (void)d;
    char *a = f ? g_file_get_basename(f) : NULL, *b = other ? g_file_get_basename(other) : NULL;
    bool hidden = (!a || a[0] == '.') && (!b || b[0] == '.');
    g_free(a);
    g_free(b);
    if (!hidden && !ob.later) ob.later = g_timeout_add(300, ob_later, NULL);
}

static void ob_watch(void)
{
    char dir[PATH_MAX] = "";
    if (ob.alias[0]) ob_dir(ob.alias, dir, sizeof(dir));
    if (ob.mon && !strcmp(dir, ob.watched)) return;
    if (ob.mon) {
        g_file_monitor_cancel(ob.mon);
        g_object_unref(ob.mon);
        ob.mon = NULL;
    }
    g_strlcpy(ob.watched, dir, sizeof(ob.watched));
    if (!dir[0]) return;
    GFile *f = g_file_new_for_path(dir);
    ob.mon = g_file_monitor_directory(f, G_FILE_MONITOR_WATCH_MOVES, NULL, NULL);
    g_object_unref(f);
    if (ob.mon) g_signal_connect(ob.mon, "changed", G_CALLBACK(ob_changed), NULL);
}

static void ob_who_changed(GtkComboBox *cb, gpointer d)
{
    (void)d;
    const char *id = gtk_combo_box_get_active_id(cb);
    g_strlcpy(ob.alias, id ? id : "", sizeof(ob.alias));
    ob_error("");
    ob_set_copying(ob_copy != NULL);
    ob_watch();
    outbox_list();
}

/* The contact choice: paired contacts may have changed. */
static void outbox_refresh(void)
{
    char keep[ALIAS_LEN];
    g_strlcpy(keep, ob.alias, sizeof(keep));
    g_signal_handlers_block_by_func(ob.who, ob_who_changed, NULL);
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(ob.who));
    mpcp_contact_t *list[MAX_CONTACTS];
    int n = dt3_paired_list(list, true);
    for (int i = 0; i < n; i++) gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(ob.who), list[i]->alias, list[i]->alias);
    if (!keep[0] || !gtk_combo_box_set_active_id(GTK_COMBO_BOX(ob.who), keep))
        gtk_combo_box_set_active(GTK_COMBO_BOX(ob.who), n ? 0 : -1);
    g_signal_handlers_unblock_by_func(ob.who, ob_who_changed, NULL);
    ob_who_changed(GTK_COMBO_BOX(ob.who), NULL);
}

static GtkWidget *build_outbox(void)
{
    ob.items = g_new0(ob_item_t, OB_MAX);
    ob.card = card("Outbox");
    GtkWidget *note = label("What a contact collects from you, oldest first. Collected items move to sent/.",
                            "muted small");
    gtk_box_pack_start(GTK_BOX(ob.card), note, FALSE, FALSE, 0);
    GtkWidget *bar = hbox(8);
    ob.who = gtk_combo_box_text_new();
    g_signal_connect(ob.who, "changed", G_CALLBACK(ob_who_changed), NULL);
    gtk_box_pack_start(GTK_BOX(bar), label("For", "muted small"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), ob.who, FALSE, FALSE, 0);
    ob.add_dir = button("Add folder", NULL, G_CALLBACK(ob_add), GINT_TO_POINTER(1));
    ob.add_file = button("Add files", NULL, G_CALLBACK(ob_add), NULL);
    gtk_box_pack_end(GTK_BOX(bar), ob.add_dir, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(bar), ob.add_file, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(ob.card), bar, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(ob.card), list_scroll(&ob.list), TRUE, TRUE, 0);
    ob.copy_row = hbox(10);
    ob.copy_lbl = label("", "small");
    GtkWidget *stop = button("Stop", "flat", G_CALLBACK(ob_stop), NULL);
    gtk_box_pack_start(GTK_BOX(ob.copy_row), ob.copy_lbl, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(ob.copy_row), stop, FALSE, FALSE, 0);
    gtk_widget_show(ob.copy_lbl);
    gtk_widget_show(stop);
    gtk_widget_set_no_show_all(ob.copy_row, TRUE);
    gtk_box_pack_start(GTK_BOX(ob.card), ob.copy_row, FALSE, FALSE, 0);
    ob.err = label("", "error small");
    gtk_widget_set_no_show_all(ob.err, TRUE);
    gtk_box_pack_start(GTK_BOX(ob.card), ob.err, FALSE, FALSE, 0);
    GtkWidget *foot = hbox(8);
    ob.sent = label("", "muted small");
    gtk_box_pack_start(GTK_BOX(foot), ob.sent, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(foot), button("Open folder", "flat", G_CALLBACK(ob_open), NULL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(ob.card), foot, FALSE, FALSE, 0);
    static GtkTargetEntry targets[] = { { (char *)"text/uri-list", 0, 0 } };
    gtk_drag_dest_set(ob.card, GTK_DEST_DEFAULT_ALL, targets, 1, GDK_ACTION_COPY);
    g_signal_connect(ob.card, "drag-data-received", G_CALLBACK(ob_drop), NULL);
    return ob.card;
}

/* How many items wait in a contact's outbox (without creating it). */
static int queued_for(const char *alias)
{
    char *dir = g_build_filename(g_cfg.server_dir, "outbox", alias, NULL);
    int n = ob_scan(dir, NULL, OB_MAX, NULL);
    g_free(dir);
    return n;
}

static GtkWidget *sv_list, *sv_go, *sv_state, *sv_refused;

static GtkWidget *build_server(void)
{
    GtkWidget *col, *end, *v = page("Server",
                                    "Leave this device running: paired contacts can push files to it and collect what "
                                    "you queue for them. Nobody else gets in, and contacts only from their stored "
                                    "address. What arrives stays locked in the Inbox until you release it.",
                                    &col, &end);
    sv_state = label("Off", "state");
    gtk_label_set_line_wrap(GTK_LABEL(sv_state), FALSE);
    sv_go = button("Start server", "suggested-action", G_CALLBACK(server_toggle), NULL);
    gtk_box_pack_start(GTK_BOX(end), sv_state, FALSE, FALSE, 6);
    gtk_box_pack_start(GTK_BOX(end), sv_go, FALSE, FALSE, 0);
    GtkWidget *cols = hbox(14);
    gtk_box_set_homogeneous(GTK_BOX(cols), TRUE);
    GtkWidget *left = vbox(14);
    GtkWidget *who = card("Who can connect");
    sv_list = vbox(8);
    gtk_box_pack_start(GTK_BOX(who), sv_list, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(left), who, FALSE, FALSE, 0);
    GtkWidget *ref = card("Turned away");
    gtk_box_pack_start(GTK_BOX(ref), list_scroll(&sv_refused), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(left), ref, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(cols), left, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(cols), build_outbox(), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(col), cols, TRUE, TRUE, 0);
    return v;
}

static void server_refresh(void)
{
    clear_list(sv_list);
    mpcp_contact_t *list[MAX_CONTACTS];
    int n = dt3_paired_list(list, true);
    if (n == 0)
        gtk_box_pack_start(GTK_BOX(sv_list),
                           label("Nobody yet. Pair a device on the People page, with its address.", "muted small"),
                           FALSE, FALSE, 0);
    for (int i = 0; i < n; i++) {
        char hp[160];
        dt3_hostport(list[i]->host, list[i]->port, hp, sizeof(hp));
        int q = queued_for(list[i]->alias);
        GtkWidget *row = hbox(10), *s = hbox(0);
        add_class(s, "seal");
        gtk_widget_set_valign(s, GTK_ALIGN_CENTER);
        gtk_box_pack_start(GTK_BOX(row), s, FALSE, FALSE, 0);
        GtkWidget *a = label(list[i]->alias, "strong");
        gtk_label_set_line_wrap(GTK_LABEL(a), FALSE);
        gtk_label_set_ellipsize(GTK_LABEL(a), PANGO_ELLIPSIZE_END);
        gtk_box_pack_start(GTK_BOX(row), a, FALSE, FALSE, 0);
        GtkWidget *h = label(hp, "mono muted");
        gtk_label_set_line_wrap(GTK_LABEL(h), FALSE);
        gtk_label_set_ellipsize(GTK_LABEL(h), PANGO_ELLIPSIZE_END);
        gtk_box_pack_start(GTK_BOX(row), h, TRUE, TRUE, 0);
        if (q) {
            char t[32];
            snprintf(t, sizeof(t), "%d queued", q);
            gtk_box_pack_end(GTK_BOX(row), label(t, "count"), FALSE, FALSE, 0);
        }
        gtk_box_pack_start(GTK_BOX(sv_list), row, FALSE, FALSE, 0);
    }
    gtk_widget_show_all(sv_list);
    clear_list(sv_refused);
    int shown = 0;
    for (guint i = 0; lg_cache && i < lg_cache->len && shown < 100; i++) {
        const lg_entry_t *e = &g_array_index(lg_cache, lg_entry_t, i);
        if (strcmp(e->what, "REJECT") && strcmp(e->what, "TAMPER")) continue;
        gtk_list_box_insert(GTK_LIST_BOX(sv_refused), log_row(e, true), -1);
        shown++;
    }
    if (!shown)
        list_empty(sv_refused, "Nobody so far. A device that is not a paired contact, or not at its stored "
                               "address, is dropped before any key is tried, and listed here.");
    gtk_widget_show_all(sv_refused);
    bool on = busy_op == OP_SERVER;
    label_text(sv_state, on ? "Running" : "Off");
    GtkStyleContext *c = gtk_widget_get_style_context(sv_state);
    if (on) gtk_style_context_add_class(c, "on");
    else gtk_style_context_remove_class(c, "on");
    gtk_button_set_label(GTK_BUTTON(sv_go), on ? "Stop server" : "Start server");
    gtk_widget_set_sensitive(sv_go, busy_op == OP_NONE || on);
}

/* ---------------------------------------------------------------------
 * Inbox (quarantine)
 * --------------------------------------------------------------------- */
static GtkWidget *ib_list;
static dt3_qitem_t *ib_items;
static int ib_n;

static void inbox_release(GtkButton *b, gpointer d)
{
    (void)b;
    int i = GPOINTER_TO_INT(d);
    if (i < 0 || i >= ib_n || busy_op != OP_NONE) return;
    char q[400], t[1400];
    snprintf(q, sizeof(q), "Release %s from %s?", ib_items[i].name, ib_items[i].alias);
    snprintf(t, sizeof(t), "It is unlocked into %s/released/%s/. Scan it before opening anything inside.",
             g_cfg.server_dir, ib_items[i].alias);
    if (!confirm(q, t, "Release", false)) return;
    job_t *j = g_new0(job_t, 1);
    j->op = OP_RELEASE;
    j->item = ib_items[i];
    snprintf(j->path, sizeof(j->path), "%s/released/%s", g_cfg.server_dir, ib_items[i].alias);
    start_job(j);
}

static void inbox_delete(GtkButton *b, gpointer d)
{
    (void)b;
    int i = GPOINTER_TO_INT(d);
    if (i < 0 || i >= ib_n || busy_op != OP_NONE) return;
    char q[400];
    snprintf(q, sizeof(q), "Delete %s for good?", ib_items[i].name);
    if (!confirm(q, NULL, "Delete", true)) return;
    dt3_qitem_t *it = &ib_items[i];
    dt3_xfer_t x;
    memset(&x, 0, sizeof(x));
    snprintf(x.name, sizeof(x.name), "%s", it->name);
    x.size = it->size;
    int rc = unlink(it->path) == 0 ? MPCP_OK : MPCP_ERR_IO;
    dt3_log(&g_cfg, "DELETE", it->alias, NULL, NULL, &x, rc, "deleted from quarantine");
    status_set(rc == MPCP_OK ? NULL : "error", rc == MPCP_OK ? "Deleted" : "Could not delete", it->name);
    refresh_all();
}

static void inbox_refresh_cb(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    refresh_all();
}

static GtkWidget *build_inbox(void)
{
    GtkWidget *col, *end, *v = page("Inbox",
                                    "What contacts push to your server waits here, locked, until you release it. "
                                    "Released files are unlocked into the released folder: scan them before "
                                    "opening anything inside.",
                                    &col, &end);
    gtk_box_pack_start(GTK_BOX(end), button("Open folder", NULL, G_CALLBACK(server_open), "inbox"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(end), button("Refresh", NULL, G_CALLBACK(inbox_refresh_cb), NULL), FALSE, FALSE, 0);
    GtkWidget *fr = list_frame(&ib_list);
    busy_track(ib_list);
    gtk_box_pack_start(GTK_BOX(col), fr, TRUE, TRUE, 0);
    ib_items = g_new0(dt3_qitem_t, 256);
    return v;
}

static void inbox_refresh(void)
{
    clear_list(ib_list);
    ib_n = dt3_inbox_scan(&g_cfg, ib_items, 256);
    if (ib_n == 0) list_empty(ib_list, "Nothing waiting. What paired contacts push to your server arrives here, locked.");
    for (int i = 0; i < ib_n; i++) {
        GtkWidget *row = gtk_list_box_row_new(), *h = hbox(14), *txt = vbox(2);
        gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
        char sz[32], when[48], sub[ALIAS_LEN + 80];
        when_text((gint64)ib_items[i].when, when, sizeof(when));
        GtkWidget *w = cell(when, "muted small num", 10, 0);
        gtk_widget_set_valign(w, GTK_ALIGN_CENTER);
        gtk_box_pack_start(GTK_BOX(h), w, FALSE, FALSE, 0);
        GtkWidget *nm = label(ib_items[i].name, NULL);
        gtk_label_set_line_wrap(GTK_LABEL(nm), FALSE);
        gtk_label_set_ellipsize(GTK_LABEL(nm), PANGO_ELLIPSIZE_MIDDLE);
        gtk_box_pack_start(GTK_BOX(txt), nm, FALSE, FALSE, 0);
        human_size(ib_items[i].size, sz, sizeof(sz));
        size_t nl = strlen(ib_items[i].name);
        bool folder = nl > 4 && !strcmp(ib_items[i].name + nl - 4, ".tar");
        snprintf(sub, sizeof(sub), "from %s     %s%s", ib_items[i].alias, sz, folder ? ", a folder" : "");
        gtk_box_pack_start(GTK_BOX(txt), label(sub, "muted small num"), FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(h), txt, TRUE, TRUE, 0);
        GtkWidget *del = button("Delete", "flat", G_CALLBACK(inbox_delete), GINT_TO_POINTER(i));
        GtkWidget *rel = button("Release", NULL, G_CALLBACK(inbox_release), GINT_TO_POINTER(i));
        gtk_widget_set_valign(del, GTK_ALIGN_CENTER);
        gtk_widget_set_valign(rel, GTK_ALIGN_CENTER);
        gtk_box_pack_end(GTK_BOX(h), rel, FALSE, FALSE, 0);
        gtk_box_pack_end(GTK_BOX(h), del, FALSE, FALSE, 0);
        gtk_container_add(GTK_CONTAINER(row), h);
        gtk_list_box_insert(GTK_LIST_BOX(ib_list), row, -1);
    }
    gtk_widget_show_all(ib_list);
    GtkWidget *child = stack ? gtk_stack_get_child_by_name(GTK_STACK(stack), "inbox") : NULL;
    if (child) {
        char t[32];
        if (ib_n) snprintf(t, sizeof(t), "Inbox  %d", ib_n);
        else snprintf(t, sizeof(t), "Inbox");
        gtk_container_child_set(GTK_CONTAINER(stack), child, "title", t, NULL);
    }
}

/* ---------------------------------------------------------------------
 * Activity (the transaction log)
 * --------------------------------------------------------------------- */
static GtkWidget *lg_list, *lg_state;

static void log_verify(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    long bad = 0, n = dt3_log_verify(g_cfg.log_file, &bad);
    char t[200];
    if (n < 0) snprintf(t, sizeof(t), "No log yet.");
    else if (bad) snprintf(t, sizeof(t), "Line %ld was changed or removed: the chain breaks there.", bad);
    else snprintf(t, sizeof(t), "All %ld entries intact: nothing was edited or deleted.", n);
    label_text(lg_state, t);
    gtk_widget_show(lg_state);
    GtkStyleContext *c = gtk_widget_get_style_context(lg_state);
    gtk_style_context_remove_class(c, "error");
    gtk_style_context_remove_class(c, "ok");
    gtk_style_context_add_class(c, bad ? "error" : "ok");
}

static void log_open(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    open_folder(g_cfg.log_file);
}

static GtkWidget *build_log(void)
{
    GtkWidget *col, *end, *v = page("Activity",
                                    "Every transfer, pairing and refused attempt, newest first. Each entry is "
                                    "chained to the one before: Verify shows whether a line was edited or removed.",
                                    &col, &end);
    gtk_box_pack_start(GTK_BOX(end), button("Open folder", NULL, G_CALLBACK(log_open), NULL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(end), button("Verify", NULL, G_CALLBACK(log_verify), NULL), FALSE, FALSE, 0);
    lg_state = label("", "small");
    gtk_widget_set_no_show_all(lg_state, TRUE);
    gtk_box_pack_start(GTK_BOX(col), lg_state, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), list_frame(&lg_list), TRUE, TRUE, 0);
    return v;
}

static void log_fill(void)
{
    clear_list(lg_list);
    guint n = lg_cache ? MIN(lg_cache->len, 300) : 0;
    for (guint i = 0; i < n; i++)
        gtk_list_box_insert(GTK_LIST_BOX(lg_list), log_row(&g_array_index(lg_cache, lg_entry_t, i), true), -1);
    if (!n) list_empty(lg_list, "Nothing yet. Transfers, pairings and refused attempts are recorded here.");
    gtk_widget_show_all(lg_list);
}

/* ---------------------------------------------------------------------
 * Settings
 * --------------------------------------------------------------------- */
static struct {
    GtkWidget *box, *profile, *profile_info, *dl, *port, *disc, *pad, *rate, *trip, *conf, *conf_path, *log_path, *srv, *me;
    bool syncing;
} st;

static void settings_sync(void);

static void setting_saved(int rc)
{
    if (rc != MPCP_OK) message(GTK_MESSAGE_ERROR, "Could not save the setting", mpcp_strerror((mpcp_err_t)rc));
    reload_config();
    settings_sync();
    refresh_all();
}

static void on_profile(GtkComboBox *cb, gpointer d)
{
    (void)d;
    if (st.syncing) return;
    const char *id = gtk_combo_box_get_active_id(cb);
    if (!id || !strcmp(id, g_cfg.profile)) return;
    for (int i = 0; ui_profile_keys[i]; i++) (void)mpcp_config_set(ui_profile_keys[i], NULL);
    setting_saved(mpcp_config_set("profile", id));
}

static void on_dl(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    char *p = choose(GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER, "Download folder", g_cfg.download_dir);
    if (!p) return;
    if (mkdir_p(p) != MPCP_OK) message(GTK_MESSAGE_ERROR, "Cannot use that folder", p);
    else {
        setting_saved(mpcp_config_set("download_dir", p));
        snprintf(rcv.dir, sizeof(rcv.dir), "%s", g_cfg.download_dir);
        recv_dir_label();
    }
    g_free(p);
}

static void on_port(GtkSpinButton *sb, gpointer d)
{
    (void)d;
    if (st.syncing) return;
    char v[16];
    snprintf(v, sizeof(v), "%d", gtk_spin_button_get_value_as_int(sb));
    setting_saved(mpcp_config_set("port_base", v));
}

static void on_disc(GtkComboBox *cb, gpointer d)
{
    (void)d;
    if (st.syncing) return;
    const char *id = gtk_combo_box_get_active_id(cb);
    if (!id) return;
    int rc = mpcp_config_set("nat_mode", !strcmp(id, "lan") ? "direct" : "auto");
    if (rc == MPCP_OK && strcmp(id, "lan")) rc = mpcp_config_set("stun", !strcmp(id, "stun") ? "true" : "false");
    setting_saved(rc);
}

static void on_switch(GObject *o, GParamSpec *ps, gpointer key)
{
    (void)ps;
    if (st.syncing) return;
    bool on = gtk_switch_get_active(GTK_SWITCH(o));
    if (!strcmp(key, "tripwire") && !on &&
        !confirm("Turn off the tripwire?",
                 "The tripwire ends a session and wipes its keys when the network path suddenly changes - a sign "
                 "of interception.",
                 "Turn off", true)) {
        settings_sync();
        return;
    }
    setting_saved(mpcp_config_set(key, on ? "true" : "false"));
}

static void on_rate(GtkSpinButton *sb, gpointer d)
{
    (void)d;
    if (st.syncing) return;
    char v[16];
    snprintf(v, sizeof(v), "%d", gtk_spin_button_get_value_as_int(sb));
    setting_saved(mpcp_config_set("rate_limit_kbps", v));
}

static void on_selftest(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    job_t *j = g_new0(job_t, 1);
    j->op = OP_SELFTEST;
    gtk_revealer_set_reveal_child(GTK_REVEALER(details_rev), TRUE);
    start_job(j);
}

static void on_conf_open(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    char p[512];
    mpcp_config_path(p, sizeof(p));
    char *dir = g_path_get_dirname(p);
    (void)mkdir_p(dir);
    open_folder(dir);
    g_free(dir);
}

/* A path: on one line, cut in the middle; all of it on hover. */
static GtkWidget *path_label(void)
{
    GtkWidget *l = label("", "small");
    gtk_label_set_line_wrap(GTK_LABEL(l), FALSE);
    gtk_label_set_ellipsize(GTK_LABEL(l), PANGO_ELLIPSIZE_MIDDLE);
    gtk_label_set_selectable(GTK_LABEL(l), TRUE);
    gtk_widget_set_can_focus(l, FALSE);
    return l;
}

static void path_set(GtkWidget *l, const char *p)
{
    label_text(l, p);
    char *v = utf8_shown(p);
    gtk_widget_set_tooltip_text(l, v);
    g_free(v);
}

static void on_srv_open(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    (void)mkdir_p(g_cfg.server_dir);
    open_folder(g_cfg.server_dir);
}

static GtkWidget *build_settings(void)
{
    GtkWidget *col, *v = page("Settings", "Saved as you change them. The terminal program uses the same settings.", &col,
                              NULL);
    GtkWidget *cols = hbox(14), *left = vbox(14), *right = vbox(14);
    gtk_box_set_homogeneous(GTK_BOX(cols), TRUE);

    GtkWidget *c = card("Privacy and speed");
    st.profile = gtk_combo_box_text_new();
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(st.profile), "default", "Default");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(st.profile), "fast", "Fast");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(st.profile), "stealth", "Stealth");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(st.profile), "lan", "LAN only");
    g_signal_connect(st.profile, "changed", G_CALLBACK(on_profile), NULL);
    GtkWidget *pv = vbox(4);
    st.profile_info = label("", "muted small");
    gtk_label_set_max_width_chars(GTK_LABEL(st.profile_info), 34);
    gtk_box_pack_start(GTK_BOX(pv), st.profile, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(pv), st.profile_info, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(c), field("Profile", "Sets the options below to a sensible mix", pv), FALSE, FALSE, 0);
    st.pad = gtk_switch_new();
    g_signal_connect(st.pad, "notify::active", G_CALLBACK(on_switch), (gpointer) "pad_traffic");
    gtk_box_pack_start(GTK_BOX(c), field("Size padding", "Hides the exact size of what you send", st.pad), FALSE, FALSE, 0);
    st.trip = gtk_switch_new();
    g_signal_connect(st.trip, "notify::active", G_CALLBACK(on_switch), (gpointer) "tripwire");
    gtk_box_pack_start(GTK_BOX(c), field("Tripwire", "Ends a session and wipes its keys if the network path suddenly changes",
                                         st.trip),
                       FALSE, FALSE, 0);
    st.rate = gtk_spin_button_new_with_range(0, 1000000, 100);
    gtk_entry_set_width_chars(GTK_ENTRY(st.rate), 8);
    g_signal_connect(st.rate, "value-changed", G_CALLBACK(on_rate), NULL);
    gtk_box_pack_start(GTK_BOX(c), field("Speed limit", "KB/s; 0 means no limit", st.rate), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(left), c, FALSE, FALSE, 0);

    c = card("Files");
    st.dl = button("", NULL, G_CALLBACK(on_dl), NULL);
    gtk_box_pack_start(GTK_BOX(c), field("Download folder", "Where received files go", st.dl), FALSE, FALSE, 0);
    GtkWidget *srv = hbox(6);
    st.srv = path_label();
    gtk_box_pack_start(GTK_BOX(srv), st.srv, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(srv), button("Open", "flat", G_CALLBACK(on_srv_open), NULL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(c), field("Server folder", "Its inbox and outbox, a folder per contact", srv), FALSE,
                       FALSE, 0);
    gtk_box_pack_start(GTK_BOX(left), c, FALSE, FALSE, 0);

    c = card("Network");
    st.disc = gtk_combo_box_text_new();
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(st.disc), "stun", "UPnP and STUN");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(st.disc), "upnp", "UPnP only");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(st.disc), "lan", "Local network only");
    g_signal_connect(st.disc, "changed", G_CALLBACK(on_disc), NULL);
    gtk_box_pack_start(GTK_BOX(c),
                       field("Discovery",
                             "How your internet address is found: UPnP asks your router, STUN a public server",
                             st.disc),
                       FALSE, FALSE, 0);
    st.port = gtk_spin_button_new_with_range(1024, 65535, 1);
    gtk_entry_set_width_chars(GTK_ENTRY(st.port), 6);
    g_signal_connect(st.port, "value-changed", G_CALLBACK(on_port), NULL);
    gtk_box_pack_start(GTK_BOX(c), field("UDP port", "Forward this port for incoming transfers", st.port), FALSE, FALSE,
                       0);
    gtk_box_pack_start(GTK_BOX(right), c, FALSE, FALSE, 0);

    c = card("About");
    st.conf = label("", NULL);
    gtk_box_pack_start(GTK_BOX(c), st.conf, FALSE, FALSE, 0);
    st.conf_path = path_label();
    gtk_box_pack_start(GTK_BOX(c), line("Settings file", st.conf_path), FALSE, FALSE, 0);
    st.log_path = path_label();
    gtk_box_pack_start(GTK_BOX(c), line("Log", st.log_path), FALSE, FALSE, 0);
    st.me = label("", "mono small");
    gtk_label_set_selectable(GTK_LABEL(st.me), TRUE);
    gtk_widget_set_can_focus(st.me, FALSE);
    gtk_widget_set_tooltip_text(st.me, "This device's identity. Paired contacts see the same on their side.");
    gtk_box_pack_start(GTK_BOX(c), line("This device", st.me), FALSE, FALSE, 0);
    GtkWidget *row = hbox(8);
    GtkWidget *tb = button("Run self-test", NULL, G_CALLBACK(on_selftest), NULL);
    gtk_widget_set_tooltip_text(tb, "Checks the encryption, framing and file handling on this device");
    busy_track(tb);
    gtk_box_pack_start(GTK_BOX(row), tb, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), button("Open settings folder", "flat", G_CALLBACK(on_conf_open), NULL), FALSE,
                       FALSE, 0);
    gtk_box_pack_end(GTK_BOX(c), row, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(right), c, TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(cols), left, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(cols), right, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(col), cols, FALSE, FALSE, 0);
    st.box = cols;
    busy_track(cols);
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_container_add(GTK_CONTAINER(sw), v);
    return sw;
}

static void settings_sync(void)
{
    st.syncing = true;
    gtk_combo_box_set_active_id(GTK_COMBO_BOX(st.profile), g_cfg.profile);
    label_text(st.profile_info, ui_profile_info(g_cfg.profile));
    gtk_switch_set_active(GTK_SWITCH(st.pad), g_cfg.pad_traffic);
    gtk_switch_set_active(GTK_SWITCH(st.trip), g_cfg.tripwire);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(st.rate), g_cfg.rate_limit_kbps);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(st.port), g_cfg.port_base);
    gtk_combo_box_set_active_id(GTK_COMBO_BOX(st.disc), g_cfg.nat_mode == MPCP_NAT_DIRECT ? "lan"
                                                        : g_cfg.stun                      ? "stun"
                                                                                          : "upnp");
    button_text(st.dl, g_cfg.download_dir, PANGO_ELLIPSIZE_MIDDLE, 30);
    path_set(st.srv, g_cfg.server_dir);
    char p[512], t[160];
    mpcp_config_path(p, sizeof(p));
    path_set(st.conf_path, p);
    path_set(st.log_path, g_cfg.log_file);
    snprintf(t, sizeof(t), "Delta-T 5.0, protocol version %d", DT3_VERSION);
    label_text(st.conf, t);
    label_text(st.me, gtk_label_get_text(GTK_LABEL(pp.me)));
    st.syncing = false;
}

/* ---------------------------------------------------------------------
 * Window
 * --------------------------------------------------------------------- */
static void refresh_all(void)
{
    log_load();
    if (busy_op == OP_NONE) {
        people_fill();
        inbox_refresh();
    } else {
        history_fill();
    }
    server_refresh();
    outbox_refresh();
    log_fill();
    settings_sync();
    char t[160];
    snprintf(t, sizeof(t), "Port %u, %s profile", g_cfg.port_base, g_cfg.profile);
    label_text(f_info, t);
}

static void on_stack_page(GObject *o, GParamSpec *ps, gpointer d)
{
    (void)ps;
    (void)d;
    const char *name = gtk_stack_get_visible_child_name(GTK_STACK(o));
    if (!name) return;
    if (!strcmp(name, "inbox")) {
        if (busy_op == OP_NONE) inbox_refresh();
        return;
    }
    if (strcmp(name, "log") && strcmp(name, "people") && strcmp(name, "server")) return;
    log_load();
    if (!strcmp(name, "log")) log_fill();
    else if (!strcmp(name, "people")) history_fill();
    else server_refresh();
}

static void on_open_saved(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    if (last_saved[0]) open_folder(last_saved);
}

static void on_details(GtkToggleButton *b, gpointer d)
{
    (void)d;
    gtk_revealer_set_reveal_child(GTK_REVEALER(details_rev), gtk_toggle_button_get_active(b));
}

static gboolean on_close(GtkWidget *w, GdkEvent *e, gpointer d)
{
    (void)w;
    (void)e;
    (void)d;
    if (busy_op == OP_NONE && !ob_copy) return FALSE;
    if (busy_op == OP_NONE) {
        if (!confirm("Stop copying into the outbox and quit?", "Nothing half-copied is left in the queue.", "Quit",
                     true))
            return TRUE;
    } else if (!confirm(busy_op == OP_SERVER ? "Stop the server and quit?" : "Stop the transfer and quit?",
                        "A partial download is kept and resumes next time.", "Quit", true)) {
        return TRUE;
    }
    quit_after_job = true; /* once the job and the copy have both stopped */
    g_atomic_int_set(&ob_copy_stop, 1);
    on_cancel(NULL, NULL);
    gtk_widget_hide(win);
    return TRUE;
}

static GtkWidget *build_footer(void)
{
    GtkWidget *f = vbox(0);
    add_class(f, "footer");
    f_bar = gtk_progress_bar_new();
    add_class(f_bar, "wire");
    gtk_box_pack_start(GTK_BOX(f), f_bar, FALSE, FALSE, 0);
    GtkWidget *row = hbox(12);
    add_class(row, "footer-row");
    f_wire = gtk_drawing_area_new();
    gtk_widget_set_size_request(f_wire, (int)(WIRE_CELLS * (WIRE_CW + WIRE_GAP) - WIRE_GAP), 14);
    gtk_widget_set_valign(f_wire, GTK_ALIGN_CENTER);
    g_signal_connect(f_wire, "draw", G_CALLBACK(on_wire_draw), NULL);
    gtk_widget_set_tooltip_text(f_wire, "Every packet on the wire is the same size: data and decoys look alike");
    f_status = label("Ready", "strong");
    gtk_label_set_line_wrap(GTK_LABEL(f_status), FALSE);
    f_detail = label("", "muted small");
    gtk_label_set_line_wrap(GTK_LABEL(f_detail), FALSE);
    gtk_label_set_ellipsize(GTK_LABEL(f_detail), PANGO_ELLIPSIZE_END);
    gtk_label_set_width_chars(GTK_LABEL(f_detail), 10);
    gtk_label_set_selectable(GTK_LABEL(f_detail), TRUE);
    gtk_widget_set_can_focus(f_detail, FALSE);
    f_rate = label("", "small num");
    gtk_label_set_line_wrap(GTK_LABEL(f_rate), FALSE);
    gtk_widget_set_no_show_all(f_rate, TRUE);
    f_info = label("", "muted small");
    gtk_label_set_line_wrap(GTK_LABEL(f_info), FALSE);
    f_open = button("Show in folder", "flat", G_CALLBACK(on_open_saved), NULL);
    gtk_widget_set_no_show_all(f_open, TRUE);
    f_cancel = button("Stop", NULL, G_CALLBACK(on_cancel), NULL);
    gtk_widget_set_no_show_all(f_cancel, TRUE);
    GtkWidget *det = gtk_toggle_button_new_with_label("Details");
    add_class(det, "flat");
    gtk_widget_set_tooltip_text(det, "What the engine reports, line by line");
    g_signal_connect(det, "toggled", G_CALLBACK(on_details), NULL);
    gtk_box_pack_start(GTK_BOX(row), f_wire, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), f_status, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), f_detail, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(row), f_rate, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), f_info, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), f_open, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), f_cancel, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), det, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(f), row, FALSE, FALSE, 0);
    f_addrs_row = hbox(10);
    add_class(f_addrs_row, "footer-row");
    gtk_widget_set_margin_top(f_addrs_row, -4);
    GtkWidget *al = label("Give them your address", "muted small");
    gtk_label_set_line_wrap(GTK_LABEL(al), FALSE);
    gtk_box_pack_start(GTK_BOX(f_addrs_row), al, FALSE, FALSE, 0);
    f_addrs = label("", "mono");
    gtk_label_set_selectable(GTK_LABEL(f_addrs), TRUE);
    gtk_box_pack_start(GTK_BOX(f_addrs_row), f_addrs, TRUE, TRUE, 0);
    gtk_widget_set_no_show_all(f_addrs_row, TRUE);
    GList *kids = gtk_container_get_children(GTK_CONTAINER(f_addrs_row));
    for (GList *k = kids; k; k = k->next) gtk_widget_show(k->data);
    g_list_free(kids);
    gtk_box_pack_start(GTK_BOX(f), f_addrs_row, FALSE, FALSE, 0);
    return f;
}

/* ---------------------------------------------------------------------
 * Start-up: noise - a field of identical cells, all a sniffer gets to see
 * - out of which the delta locks in, then the app.  About 1.2 s; a click or
 * a key skips to the end; not shown when the desktop turns animations off.
 * --------------------------------------------------------------------- */
#define SP_PITCH 8
#define SP_CELL 6
#define SP_FADE_MS 980.0
#define SP_END_MS 1260.0

static struct {
    GtkWidget *area;
    gint64 t0, now;
    int w, h, cols, rows;
    float *r;      /* per cell: when it first shows, 0..1 */
    uint8_t *mark; /* per cell: part of the delta */
    uint8_t *lv;   /* per cell, this frame: 0 off, 1..8 noise, 9..16 gold */
    double mx, my, ms;
} sp;

static float sp_hash(uint32_t x)
{
    x ^= x >> 16;
    x *= 0x7feb352dU;
    x ^= x >> 15;
    x *= 0x846ca68bU;
    x ^= x >> 16;
    return (float)(x & 0xffffffU) / 16777216.0f;
}

/* Distance from p to the segment a-b. */
static double sp_seg(double px, double py, const double *a, const double *b)
{
    double vx = b[0] - a[0], vy = b[1] - a[1], wx = px - a[0], wy = py - a[1];
    double t = (vx * wx + vy * wy) / (vx * vx + vy * vy);
    t = t < 0 ? 0 : t > 1 ? 1 : t;
    double dx = wx - t * vx, dy = wy - t * vy;
    return sqrt(dx * dx + dy * dy);
}

static bool sp_in(double px, double py, const double *v)
{
    bool neg = false, pos = false;
    for (int i = 0; i < 3; i++) {
        const double *a = v + 2 * i, *b = v + 2 * ((i + 1) % 3);
        double c = (b[0] - a[0]) * (py - a[1]) - (b[1] - a[1]) * (px - a[0]);
        neg |= c < 0;
        pos |= c > 0;
    }
    return !(neg && pos);
}

static void sp_layout(int w, int h)
{
    /* the icon's geometry, on a 256 grid */
    static const double outer[6] = { 128, 58, 198, 186, 58, 186 }, inner[6] = { 128, 122, 152, 166, 104, 166 };
    sp.w = w;
    sp.h = h;
    sp.cols = w / SP_PITCH + 1;
    sp.rows = h / SP_PITCH + 1;
    size_t n = (size_t)sp.cols * (size_t)sp.rows;
    g_free(sp.r);
    g_free(sp.mark);
    g_free(sp.lv);
    sp.r = g_new(float, n);
    sp.mark = g_new0(uint8_t, n);
    sp.lv = g_new0(uint8_t, n);
    sp.ms = CLAMP(MIN(w, h) * 0.5, 140.0, 300.0);
    sp.mx = (w - sp.ms) / 2;
    sp.my = (h - sp.ms) / 2 - sp.ms * 0.06;
    for (int j = 0; j < sp.rows; j++)
        for (int i = 0; i < sp.cols; i++) {
            size_t k = (size_t)j * (size_t)sp.cols + (size_t)i;
            double u = (i * SP_PITCH + SP_PITCH / 2.0 - sp.mx) * 256.0 / sp.ms;
            double v = (j * SP_PITCH + SP_PITCH / 2.0 - sp.my) * 256.0 / sp.ms, d = 1e9;
            for (int e = 0; e < 3; e++) d = MIN(d, sp_seg(u, v, outer + 2 * e, outer + 2 * ((e + 1) % 3)));
            sp.mark[k] = d <= 11.0 || sp_in(u, v, inner);
            sp.r[k] = sp_hash((uint32_t)k * 2654435761U + 17U);
        }
}

static gboolean sp_draw(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    int W = gtk_widget_get_allocated_width(w), H = gtk_widget_get_allocated_height(w);
    if (W != sp.w || H != sp.h) sp_layout(W, H);
    double t = sp.t0 ? (double)(sp.now - sp.t0) / 1000.0 : 0;
    double fade = t < SP_FADE_MS ? 1 : 1 - (t - SP_FADE_MS) / (SP_END_MS - SP_FADE_MS);
    fade = fade < 0 ? 0 : fade * fade * (3 - 2 * fade);
    double noise = t < 480 ? 1 : t > 860 ? 0 : 1 - (t - 480) / 380;
    size_t n = (size_t)sp.cols * (size_t)sp.rows;
    uint32_t frame = (uint32_t)(t / 70.0);
    for (size_t k = 0; k < n; k++) {
        double r = sp.r[k], lock = 360.0 + r * 380.0;
        uint8_t lv = 0;
        if (t >= r * 420.0) {
            if (sp.mark[k] && t >= lock) {
                double g = MIN(1.0, (t - lock) / 140.0);
                lv = (uint8_t)(9 + (int)(g * 7.0 + 0.5));
            } else {
                double a = (0.25 + 0.75 * sp_hash((uint32_t)k ^ (frame * 0x9e3779b9U))) * (sp.mark[k] ? 1 : noise);
                int q = (int)(a * 8.0);
                lv = (uint8_t)(q > 8 ? 8 : q);
            }
        }
        sp.lv[k] = lv;
    }
    cairo_push_group(cr);
    set_rgb(cr, C_AI, 1);
    cairo_paint(cr);
    const double off = (SP_PITCH - SP_CELL) / 2.0;
    for (int lv = 1; lv <= 16; lv++) {
        bool any = false;
        for (size_t k = 0; k < n; k++) {
            if (sp.lv[k] != lv) continue;
            int i = (int)(k % (size_t)sp.cols), j = (int)(k / (size_t)sp.cols);
            cairo_rectangle(cr, i * SP_PITCH + off, j * SP_PITCH + off, SP_CELL, SP_CELL);
            any = true;
        }
        if (!any) continue;
        if (lv <= 8) set_rgb(cr, C_KINARI, lv / 8.0 * 0.22);
        else set_rgb(cr, C_KIHADA, (lv - 8) / 8.0);
        cairo_fill(cr);
    }
    if (t > 640) {
        PangoLayout *pl = gtk_widget_create_pango_layout(w, "Delta-T");
        PangoFontDescription *fd = pango_font_description_copy(
            pango_context_get_font_description(gtk_widget_get_pango_context(w)));
        pango_font_description_set_weight(fd, PANGO_WEIGHT_HEAVY);
        pango_font_description_set_absolute_size(fd, 26 * PANGO_SCALE);
        pango_layout_set_font_description(pl, fd);
        int lw, lh;
        pango_layout_get_pixel_size(pl, &lw, &lh);
        cairo_move_to(cr, (W - lw) / 2.0, sp.my + sp.ms * 0.80);
        set_rgb(cr, C_KINARI, MIN(1.0, (t - 640) / 240.0));
        pango_cairo_show_layout(cr, pl);
        pango_font_description_free(fd);
        g_object_unref(pl);
    }
    cairo_pop_group_to_source(cr);
    cairo_paint_with_alpha(cr, fade);
    return TRUE;
}

static gboolean sp_end(gpointer d)
{
    (void)d;
    if (sp.area) gtk_widget_destroy(sp.area);
    sp.area = NULL;
    g_free(sp.r);
    g_free(sp.mark);
    g_free(sp.lv);
    sp.r = NULL;
    sp.mark = sp.lv = NULL;
    return G_SOURCE_REMOVE;
}

static gboolean sp_tick(GtkWidget *w, GdkFrameClock *fc, gpointer d)
{
    (void)d;
    sp.now = gdk_frame_clock_get_frame_time(fc);
    if (!sp.t0) sp.t0 = sp.now;
    if (sp.now - sp.t0 >= (gint64)(SP_END_MS * 1000)) {
        g_idle_add(sp_end, NULL);
        return G_SOURCE_REMOVE;
    }
    gtk_widget_queue_draw(w);
    return G_SOURCE_CONTINUE;
}

/* A click or a key: straight to the fade. */
static void sp_skip(void)
{
    gint64 fade = (gint64)(SP_FADE_MS * 1000);
    if (sp.area && sp.t0 && sp.now - sp.t0 < fade) sp.t0 = sp.now - fade;
}

static gboolean sp_click(GtkWidget *w, GdkEventButton *e, gpointer d)
{
    (void)w;
    (void)e;
    (void)d;
    sp_skip();
    return TRUE;
}

static gboolean splash_key(GtkWidget *w, GdkEventKey *e, gpointer d)
{
    (void)w;
    (void)e;
    (void)d;
    if (!sp.area) return FALSE;
    sp_skip();
    return TRUE;
}

static void splash_start(GtkWidget *overlay)
{
    if (!animations_on()) return;
    sp.area = gtk_drawing_area_new();
    gtk_widget_add_events(sp.area, GDK_BUTTON_PRESS_MASK);
    g_signal_connect(sp.area, "draw", G_CALLBACK(sp_draw), NULL);
    g_signal_connect(sp.area, "button-press-event", G_CALLBACK(sp_click), NULL);
    gtk_overlay_add_overlay(GTK_OVERLAY(overlay), sp.area);
    gtk_widget_add_tick_callback(sp.area, sp_tick, NULL, NULL);
}

static void build_window(GtkApplication *app)
{
    win = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(win), "Delta-T");
    gtk_window_set_default_size(GTK_WINDOW(win), 980, 650);
    gtk_window_set_position(GTK_WINDOW(win), GTK_WIN_POS_CENTER);
    g_signal_connect(win, "delete-event", G_CALLBACK(on_close), NULL);
    g_signal_connect(win, "key-press-event", G_CALLBACK(splash_key), NULL);

    stack = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(stack), GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(GTK_STACK(stack), 120);
    gtk_stack_add_titled(GTK_STACK(stack), build_people(), "people", "People");
    gtk_stack_add_titled(GTK_STACK(stack), build_server(), "server", "Server");
    gtk_stack_add_titled(GTK_STACK(stack), build_inbox(), "inbox", "Inbox");
    gtk_stack_add_titled(GTK_STACK(stack), build_log(), "log", "Activity");
    gtk_stack_add_titled(GTK_STACK(stack), build_settings(), "settings", "Settings");
    g_signal_connect(stack, "notify::visible-child-name", G_CALLBACK(on_stack_page), NULL);

    GtkWidget *hb = gtk_header_bar_new();
    gtk_header_bar_set_show_close_button(GTK_HEADER_BAR(hb), TRUE);
    GtkWidget *brand = hbox(8), *mark = gtk_drawing_area_new();
    gtk_widget_set_size_request(mark, 18, 18);
    gtk_widget_set_valign(mark, GTK_ALIGN_CENTER);
    g_signal_connect(mark, "draw", G_CALLBACK(on_mark_draw), NULL);
    gtk_box_pack_start(GTK_BOX(brand), mark, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(brand), label("Delta-T", "brand"), FALSE, FALSE, 0);
    gtk_header_bar_pack_start(GTK_HEADER_BAR(hb), brand);
    GtkWidget *tabs = gtk_stack_switcher_new();
    gtk_stack_switcher_set_stack(GTK_STACK_SWITCHER(tabs), GTK_STACK(stack));
    gtk_header_bar_set_custom_title(GTK_HEADER_BAR(hb), tabs);
    gtk_window_set_titlebar(GTK_WINDOW(win), hb);

    GtkWidget *main = vbox(0);
    gtk_box_pack_start(GTK_BOX(main), stack, TRUE, TRUE, 0);
    details_rev = gtk_revealer_new();
    gtk_revealer_set_transition_type(GTK_REVEALER(details_rev), GTK_REVEALER_TRANSITION_TYPE_SLIDE_UP);
    GtkWidget *dsw = gtk_scrolled_window_new(NULL, NULL);
    gtk_widget_set_size_request(dsw, -1, 180);
    add_class(dsw, "details-pane");
    details_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(details_view), FALSE);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(details_view), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(details_view), TRUE);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(details_view), 14);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(details_view), 8);
    add_class(details_view, "details");
    gtk_container_add(GTK_CONTAINER(dsw), details_view);
    gtk_container_add(GTK_CONTAINER(details_rev), dsw);
    gtk_box_pack_start(GTK_BOX(main), details_rev, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(main), build_footer(), FALSE, FALSE, 0);
    GtkWidget *ov = gtk_overlay_new();
    gtk_container_add(GTK_CONTAINER(ov), main);
    splash_start(ov);
    gtk_container_add(GTK_CONTAINER(win), ov);

    gtk_widget_show_all(hb);
    gtk_widget_show_all(ov);
    gtk_widget_hide(snd.chosen);
    refresh_all();
    status_set(NULL, "Ready", "");
    gtk_widget_show(win);
}

/* DELTA_T_SMOKE=1: start, check that themed icons load (pixbuf loaders and
 * icon theme present - what a Windows bundle can miss), quit.  For CI. */
static int smoke_rc = -1;

static gboolean smoke_quit(gpointer d)
{
    (void)d;
    GError *e = NULL;
    GdkPixbuf *p = gtk_icon_theme_load_icon(gtk_icon_theme_get_default(), "pan-down-symbolic", 16, 0, &e);
    smoke_rc = p ? 0 : 3;
    fprintf(stderr, "smoke: window up, icon %s%s%s\n", p ? "ok" : "FAILED", e ? ": " : "", e ? e->message : "");
    if (p) g_object_unref(p);
    if (e) g_error_free(e);
    g_application_quit(g_application_get_default());
    return G_SOURCE_REMOVE;
}

static void on_activate(GtkApplication *app, gpointer d)
{
    (void)d;
    if (win) {
        gtk_window_present(GTK_WINDOW(win));
        return;
    }
    GtkCssProvider *css = gtk_css_provider_new();
    gtk_css_provider_load_from_data(css, app_css, -1, NULL);
    gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), GTK_STYLE_PROVIDER(css),
                                              GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(css);
    g_object_set(gtk_settings_get_default(), "gtk-application-prefer-dark-theme", TRUE, NULL);
    GList *icons = NULL;
    static const int sizes[] = { 16, 24, 32, 48, 64, 128, 256 };
    for (size_t i = 0; i < G_N_ELEMENTS(sizes); i++) icons = g_list_append(icons, logo_pixbuf(sizes[i]));
    gtk_window_set_default_icon_list(icons);
    g_list_free_full(icons, g_object_unref);
    build_window(app);
    g_timeout_add(120, progress_tick, NULL);
    if (g_getenv("DELTA_T_SMOKE")) g_timeout_add(1500, smoke_quit, NULL);
}

static void on_open(GApplication *app, GFile **files, gint n, const gchar *hint, gpointer d)
{
    (void)hint;
    on_activate(GTK_APPLICATION(app), d);
    if (n > 0 && busy_op == OP_NONE) {
        char *p = g_file_get_path(files[0]);
        send_set_path(p);
        g_free(p);
    }
}

int main(int argc, char **argv)
{
    if (dt3_process_init() != 0) return 1;
    g_noninteractive = true; /* the engine never reads the terminal */
    g_dt3_gui = true;
    g_dt3_progress_hook = progress_hook;
    g_set_prgname("delta-t-gui");
#ifdef _WIN32
    /* No D-Bus session on Windows: without this GLib goes looking for one
     * (and warns) when the app registers. */
    g_setenv("DBUS_SESSION_BUS_ADDRESS", "disabled:", FALSE);
#endif
    g_set_application_name("Delta-T");
    out_line = g_string_new(NULL);
    addrs = g_string_new(NULL);
    busy_widgets = g_ptr_array_new();
    if (!g_getenv("DELTA_T_SMOKE")) capture_output();
    static mpcp_config_t *lock[] = { &g_cfg, &g_wcfg };
    for (size_t i = 0; i < G_N_ELEMENTS(lock); i++) sodium_mlock(lock[i], sizeof(mpcp_config_t));
    reload_config();
    contacts_load();
    GtkApplication *app = gtk_application_new(APP_ID, G_APPLICATION_HANDLES_OPEN | G_APPLICATION_NON_UNIQUE);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate), NULL);
    g_signal_connect(app, "open", G_CALLBACK(on_open), NULL);
    int rc = g_application_run(G_APPLICATION(app), argc, argv);
    g_object_unref(app);
    sodium_memzero(&g_cfg, sizeof(g_cfg));
    sodium_memzero(&g_wcfg, sizeof(g_wcfg));
    if (g_getenv("DELTA_T_SMOKE")) return smoke_rc >= 0 ? smoke_rc : 4; /* 4: never got that far */
    return rc;
}
