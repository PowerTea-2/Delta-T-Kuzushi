// Delta-T desktop app (GTK 3, Linux and Windows).
//
// The engine is Delta-T.c itself, compiled in: same protocol, files, contacts,
// settings and log as the terminal program.  Network work runs on one worker
// thread; what the engine prints is shown under "Details", its progress
// drives the bar at the bottom.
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
 * Look: dark, quiet, one accent colour
 * --------------------------------------------------------------------- */
/* Monospace that looks right on both systems (Pango falls through the list). */
#define MONO "\"Cascadia Mono\", Consolas, \"DejaVu Sans Mono\", monospace"

static const char *const app_css =
    "@define-color bg #0f1115;\n"
    "@define-color side #121519;\n"
    "@define-color card #161a20;\n"
    "@define-color line #232831;\n"
    "@define-color fg #e6e9ef;\n"
    "@define-color muted #8b93a1;\n"
    "@define-color accent #5ee6a0;\n"
    "@define-color danger #ff6b6b;\n"
    "window, .background { background-color: @bg; color: @fg; }\n"
    "headerbar { background: @side; border: none; border-bottom: 1px solid @line; box-shadow: none;"
    "  min-height: 42px; padding: 0 6px; }\n"
    "headerbar .title { font-weight: 600; }\n"
    "headerbar button { background: transparent; border-color: transparent; padding: 4px; }\n"
    "headerbar button:hover { background: alpha(@fg, 0.07); }\n"
    ".sidebar { background: @side; border-right: 1px solid @line; }\n"
    ".sidebar list { background: transparent; }\n"
    ".sidebar row { padding: 9px 14px; margin: 1px 10px; border-radius: 8px; color: @muted; }\n"
    ".sidebar row:hover { background: alpha(@fg, 0.04); color: @fg; }\n"
    ".sidebar row:selected { background: alpha(@accent, 0.12); color: @accent; }\n"
    ".sidebar row:focus, list.items row:focus { outline-style: none; outline-width: 0; }\n"
    ".brand { font-size: 16px; font-weight: 700; }\n"
    ".h1 { font-size: 22px; font-weight: 700; }\n"
    ".muted { color: @muted; }\n"
    ".small { font-size: 12px; }\n"
    ".strong { font-weight: 600; }\n"
    ".card { background: @card; border: 1px solid @line; border-radius: 12px; padding: 18px; }\n"
    ".card-title { font-weight: 700; font-size: 11px; color: @muted; }\n"
    ".dropzone { border: 2px dashed #2c333e; border-radius: 12px; padding: 26px; background: alpha(@fg, 0.015); }\n"
    ".dropzone.hover { border-color: @accent; background: alpha(@accent, 0.06); }\n"
    "button { background: #1c2129; color: @fg; border: 1px solid @line; border-radius: 8px; padding: 6px 14px;"
    "  box-shadow: none; text-shadow: none; -gtk-icon-shadow: none; background-image: none; }\n"
    "button:hover { background: #232934; }\n"
    "button:active, button:checked { background: #191d24; }\n"
    "button:disabled { color: alpha(@fg, 0.35); background: #171b21; }\n"
    "button.suggested-action { background: @accent; color: #08120d; border-color: @accent; font-weight: 700;"
    "  padding: 8px 22px; }\n"
    "button.suggested-action:hover { background: shade(@accent, 1.08); }\n"
    "button.suggested-action:disabled { background: alpha(@accent, 0.22); color: alpha(#08120d, 0.7);"
    "  border-color: transparent; }\n"
    "button.destructive-action { background: transparent; color: @danger; border-color: alpha(@danger, 0.35); }\n"
    "button.destructive-action:hover { background: alpha(@danger, 0.1); }\n"
    "button.flat { background: transparent; border-color: transparent; }\n"
    "button.flat:hover { background: alpha(@fg, 0.06); }\n"
    "entry { background: #0f1217; color: @fg; border: 1px solid #2a313c; border-radius: 8px; padding: 4px 10px;"
    "  min-height: 26px; box-shadow: none; caret-color: @accent; }\n"
    "entry:focus { border-color: @accent; }\n"
    "selection { background: alpha(@accent, 0.35); color: @fg; }\n"
    "combobox button { padding: 4px 10px; min-height: 26px; }\n"
    "menu, .menu, .context-menu { background: @card; border: 1px solid @line; padding: 4px; }\n"
    "menuitem { padding: 6px 10px; border-radius: 6px; }\n"
    "menuitem:hover { background: alpha(@accent, 0.15); color: @fg; }\n"
    "spinbutton { background: #0f1217; color: @fg; border: 1px solid #2a313c; border-radius: 8px;"
    "  caret-color: @accent; }\n"
    "spinbutton:focus { border-color: @accent; }\n"
    "spinbutton entry { border: none; background: transparent; color: @fg; min-width: 64px; }\n"
    "spinbutton button { color: @muted; }\n"
    "spinbutton button { border: none; background: transparent; border-radius: 0; }\n"
    "switch { background: #2a313c; border: none; border-radius: 14px; min-width: 40px; min-height: 22px; }\n"
    "switch:checked { background: @accent; }\n"
    "switch slider { background: #e6e9ef; border: none; border-radius: 50%; min-width: 18px; min-height: 18px;"
    "  margin: 2px; box-shadow: none; }\n"
    "progressbar trough { background: #1d222a; border: none; border-radius: 2px; min-height: 4px; }\n"
    "progressbar progress { background-image: linear-gradient(to right, #7cf2b4, #2fbfa0); border: none;"
    "  border-radius: 2px; min-height: 4px; }\n"
    ".footer { background: @side; border-top: 1px solid @line; padding: 8px 16px; }\n"
    ".details, .details text { background: #0b0d10; color: #aab2bf; font-family: " MONO "; font-size: 11px; }\n"
    ".code { font-family: " MONO "; color: @accent; }\n"
    ".bigcode { font-family: " MONO "; font-size: 24px; font-weight: 700; color: @accent; }\n"
    ".badge { border-radius: 10px; padding: 1px 8px; font-size: 11px; background: alpha(@accent, 0.12); color: @accent; }\n"
    ".badge.dim { background: alpha(@fg, 0.06); color: @muted; }\n"
    ".badge.fail { background: alpha(@danger, 0.12); color: @danger; }\n"
    "list.items { background: transparent; }\n"
    "list.items row { background: @card; color: @fg; border: 1px solid @line; border-radius: 10px;"
    "  margin-bottom: 8px; padding: 12px 14px; }\n"
    "list.items row:hover { background: #191e25; }\n"
    ".dot { min-width: 8px; min-height: 8px; border-radius: 4px; background: @muted; }\n"
    ".dot.busy { background: @accent; }\n"
    ".dot.error { background: @danger; }\n"
    ".error { color: @danger; }\n"
    ".ok { color: @accent; }\n"
    "scrollbar { background: transparent; border: none; }\n"
    "scrollbar slider { background: #2a313c; border: none; border-radius: 6px; min-width: 6px; min-height: 24px; }\n"
    "tooltip { background: @card; color: @fg; border: 1px solid @line; }\n"
    "separator { background: @line; }\n";

/* The app icon (same drawing as packaging/icons/delta-t.svg). */
static void draw_logo(cairo_t *cr, double size)
{
    cairo_save(cr);
    cairo_scale(cr, size / 256.0, size / 256.0);
    double x = 8, y = 8, w = 240, h = 240, r = 56;
    cairo_new_sub_path(cr);
    cairo_arc(cr, x + w - r, y + r, r, -G_PI / 2, 0);
    cairo_arc(cr, x + w - r, y + h - r, r, 0, G_PI / 2);
    cairo_arc(cr, x + r, y + h - r, r, G_PI / 2, G_PI);
    cairo_arc(cr, x + r, y + r, r, G_PI, 3 * G_PI / 2);
    cairo_close_path(cr);
    cairo_pattern_t *bg = cairo_pattern_create_linear(0, 0, 0, 256);
    cairo_pattern_add_color_stop_rgb(bg, 0, 0x1a / 255.0, 0x1f / 255.0, 0x27 / 255.0);
    cairo_pattern_add_color_stop_rgb(bg, 1, 0x0c / 255.0, 0x0e / 255.0, 0x12 / 255.0);
    cairo_set_source(cr, bg);
    cairo_fill_preserve(cr);
    cairo_set_source_rgb(cr, 0x2a / 255.0, 0x31 / 255.0, 0x3c / 255.0);
    cairo_set_line_width(cr, 1.5);
    cairo_stroke(cr);
    cairo_pattern_destroy(bg);
    cairo_pattern_t *ac = cairo_pattern_create_linear(0, 0, 256, 256);
    cairo_pattern_add_color_stop_rgb(ac, 0, 0x7c / 255.0, 0xf2 / 255.0, 0xb4 / 255.0);
    cairo_pattern_add_color_stop_rgb(ac, 1, 0x2f / 255.0, 0xbf / 255.0, 0xa0 / 255.0);
    cairo_set_source(cr, ac);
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
    cairo_pattern_destroy(ac);
    cairo_restore(cr);
}

static GdkPixbuf *logo_pixbuf(int size)
{
    cairo_surface_t *s = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, size, size);
    cairo_t *cr = cairo_create(s);
    draw_logo(cr, size);
    cairo_destroy(cr);
    GdkPixbuf *pb = gdk_pixbuf_get_from_surface(s, 0, 0, size, size);
    cairo_surface_destroy(s);
    return pb;
}

static gboolean on_logo_draw(GtkWidget *w, cairo_t *cr, gpointer d)
{
    (void)d;
    draw_logo(cr, gtk_widget_get_allocated_width(w));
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

static GtkWidget *win, *stack, *nav;
static mpcp_config_t g_cfg;  /* settings as saved */
static mpcp_config_t g_wcfg; /* the running job's copy (holds the one-time code) */
static int busy_op = OP_NONE;
static bool cancel_wanted, quit_after_job;
static GPtrArray *busy_widgets; /* made insensitive while a job runs */
static char last_saved[PATH_MAX];

/* footer */
static GtkWidget *f_dot, *f_status, *f_detail, *f_bar, *f_rate, *f_cancel, *f_open, *f_addrs, *f_addrs_row;
static GtkWidget *details_rev, *details_view;
static GString *out_line, *addrs;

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

static GtkWidget *label(const char *text, const char *cls)
{
    GtkWidget *l = gtk_label_new(NULL);
    if (text) label_text(l, text);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_label_set_line_wrap(GTK_LABEL(l), TRUE);
    if (cls) {
        char **v = g_strsplit(cls, " ", -1);
        for (char **t = v; *t; t++)
            if (**t) add_class(l, *t);
        g_strfreev(v);
    }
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
    if (cls) add_class(b, cls);
    if (cb) g_signal_connect(b, "clicked", cb, data);
    return b;
}

static GtkWidget *card(const char *title)
{
    GtkWidget *c = vbox(12);
    add_class(c, "card");
    if (title) {
        char *up = g_utf8_strup(title, -1);
        gtk_box_pack_start(GTK_BOX(c), label(up, "card-title"), FALSE, FALSE, 0);
        g_free(up);
    }
    return c;
}

/* A labelled control: name (and a hint below it) on the left. */
static GtkWidget *field(const char *name, const char *hint, GtkWidget *control)
{
    GtkWidget *row = hbox(16), *left = vbox(2);
    GtkWidget *n = label(name, "strong");
    gtk_box_pack_start(GTK_BOX(left), n, FALSE, FALSE, 0);
    if (hint) {
        GtkWidget *h = label(hint, "muted small");
        gtk_label_set_max_width_chars(GTK_LABEL(h), 30);
        gtk_box_pack_start(GTK_BOX(left), h, FALSE, FALSE, 0);
    }
    gtk_widget_set_size_request(left, 190, -1);
    gtk_box_pack_start(GTK_BOX(row), left, FALSE, FALSE, 0);
    gtk_widget_set_valign(control, GTK_ALIGN_CENTER);
    gtk_box_pack_start(GTK_BOX(row), control, TRUE, TRUE, 0);
    return row;
}

/* A page: title, intro, content column; scrolls when the window is small. */
static GtkWidget *page(const char *title, const char *intro, GtkWidget **content, GtkWidget **header_end)
{
    GtkWidget *col = vbox(18);
    gtk_widget_set_margin_start(col, 32);
    gtk_widget_set_margin_end(col, 32);
    gtk_widget_set_margin_top(col, 26);
    gtk_widget_set_margin_bottom(col, 26);
    GtkWidget *head = hbox(8);
    gtk_box_pack_start(GTK_BOX(head), label(title, "h1"), TRUE, TRUE, 0);
    if (header_end) {
        *header_end = hbox(8);
        gtk_box_pack_end(GTK_BOX(head), *header_end, FALSE, FALSE, 0);
    }
    GtkWidget *top = vbox(4);
    gtk_box_pack_start(GTK_BOX(top), head, FALSE, FALSE, 0);
    if (intro) gtk_box_pack_start(GTK_BOX(top), label(intro, "muted"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), top, FALSE, FALSE, 0);
    *content = col;
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_container_add(GTK_CONTAINER(sw), col);
    return sw;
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

static void status_set(const char *state, const char *text, const char *detail)
{
    GtkStyleContext *c = gtk_widget_get_style_context(f_dot);
    gtk_style_context_remove_class(c, "busy");
    gtk_style_context_remove_class(c, "error");
    if (state) gtk_style_context_add_class(c, state);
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
            gtk_widget_hide(f_bar);
            gtk_widget_hide(f_rate);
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
    gtk_widget_show(f_bar);
    gtk_widget_show(f_rate);
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(f_bar), frac > 1.0 ? 1.0 : frac);
    char a[32], b[32], r[160];
    human_size(p.done, a, sizeof(a));
    human_size(p.total, b, sizeof(b));
    double rate = p.rate;
    char rs[32];
    human_size((uint64_t)rate, rs, sizeof(rs));
    if (p.final || p.total <= p.done || rate <= 0) {
        snprintf(r, sizeof(r), "%s of %s", a, b);
    } else {
        unsigned left = (unsigned)((double)(p.total - p.done) / rate);
        snprintf(r, sizeof(r), "%s of %s  ·  %s/s  ·  %u:%02u left", a, b, rs, left / 60, left % 60);
    }
    label_text(f_rate, r);
    label_text(f_status, p.sending ? "Sending" : "Receiving");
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
    if (op == OP_NONE) {
        gtk_widget_hide(f_bar);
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

/* Code entry with New code / Copy buttons. */
static GtkWidget *code_row(GtkWidget **entry)
{
    GtkWidget *row = hbox(8);
    *entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(*entry), "e.g. orbit-velvet-...  (8 words)");
    add_class(*entry, "code");
    gtk_box_pack_start(GTK_BOX(row), *entry, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(row), button("New", NULL, G_CALLBACK(new_code), *entry), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), button("Copy", NULL, G_CALLBACK(copy_entry), *entry), FALSE, FALSE, 0);
    return row;
}

/* ---------------------------------------------------------------------
 * Send
 * --------------------------------------------------------------------- */
static struct {
    GtkWidget *drop, *empty, *chosen, *name, *info, *to, *code_box, *addr, *code, *err, *go;
    char path[PATH_MAX];
} snd;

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
    if (S_ISDIR(st.st_mode)) snprintf(info, sizeof(info), "Folder  ·  %s  (packed, unpacked safely on arrival)", snd.path);
    else {
        human_size((uint64_t)st.st_size, sz, sizeof(sz));
        snprintf(info, sizeof(info), "%s  ·  %s", sz, snd.path);
    }
    label_text(snd.info, info);
    g_free(base);
    gtk_widget_hide(snd.empty);
    gtk_widget_show(snd.chosen);
    gtk_stack_set_visible_child_name(GTK_STACK(stack), "send");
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

/* Recipient ids: "c:<alias>" (contact) or "x" (someone else, with a code). */
static void send_to_changed(GtkComboBox *cb, gpointer d)
{
    (void)d;
    const char *id = gtk_combo_box_get_active_id(cb);
    mpcp_contact_t *c = id && id[0] == 'c' ? contact_find(id + 2) : NULL;
    bool code = !c || !c->paired;
    gtk_widget_set_visible(snd.code_box, code);
    gtk_widget_set_visible(gtk_widget_get_parent(snd.addr), !c);
    label_text(snd.err, "");
}

static void send_go(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    const char *why = NULL;
    job_t *j = g_new0(job_t, 1);
    j->op = OP_SEND;
    const char *id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(snd.to));
    mpcp_contact_t *c = id && id[0] == 'c' ? contact_find(id + 2) : NULL;
    if (!snd.path[0]) why = "Choose a file or folder first.";
    else if (access(snd.path, R_OK) != 0) why = "That file cannot be read.";
    else if (c) {
        g_strlcpy(j->peer, c->alias, sizeof(j->peer));
        if (c->paired) g_strlcpy(j->contact, c->alias, sizeof(j->contact));
    } else {
        char *a = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(snd.addr))));
        snprintf(j->peer, sizeof(j->peer), "%s", a);
        g_free(a);
        if (!j->peer[0]) why = "Enter the receiver's address (IP or hostname, e.g. 192.168.1.20).";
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
    label_text(snd.err, why ? why : "");
    if (why) {
        g_free(j);
        return;
    }
    snprintf(j->path, sizeof(j->path), "%s", snd.path);
    start_job(j);
    sodium_memzero(g_cfg.psk, sizeof(g_cfg.psk));
    g_cfg.psk_len = 0;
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

static GtkWidget *build_send(void)
{
    GtkWidget *col, *sw = page("Send", "Straight to the other device, end-to-end encrypted. Nothing is stored on a server.",
                               &col, NULL);
    GtkWidget *what = card("What");
    snd.drop = vbox(10);
    add_class(snd.drop, "dropzone");
    snd.empty = vbox(10);
    GtkWidget *hint = label("Drop a file or folder here", "strong");
    gtk_widget_set_halign(hint, GTK_ALIGN_CENTER);
    gtk_box_pack_start(GTK_BOX(snd.empty), hint, FALSE, FALSE, 0);
    GtkWidget *picks = hbox(8);
    gtk_widget_set_halign(picks, GTK_ALIGN_CENTER);
    GtkWidget *bf = button("Choose file...", NULL, G_CALLBACK(send_pick), NULL);
    GtkWidget *bd = button("Choose folder...", NULL, G_CALLBACK(send_pick), GINT_TO_POINTER(1));
    gtk_box_pack_start(GTK_BOX(picks), bf, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(picks), bd, FALSE, FALSE, 0);
    busy_track(bf);
    busy_track(bd);
    gtk_box_pack_start(GTK_BOX(snd.empty), picks, FALSE, FALSE, 0);
    snd.chosen = hbox(12);
    GtkWidget *txt = vbox(3);
    snd.name = label("", "strong");
    snd.info = label("", "muted small");
    gtk_label_set_ellipsize(GTK_LABEL(snd.info), PANGO_ELLIPSIZE_MIDDLE);
    gtk_label_set_line_wrap(GTK_LABEL(snd.info), FALSE);
    gtk_box_pack_start(GTK_BOX(txt), snd.name, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(txt), snd.info, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(snd.chosen), txt, TRUE, TRUE, 0);
    GtkWidget *chg = button("Change", "flat", G_CALLBACK(send_clear), NULL);
    gtk_widget_set_valign(chg, GTK_ALIGN_CENTER);
    busy_track(chg);
    gtk_box_pack_end(GTK_BOX(snd.chosen), chg, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(snd.drop), snd.empty, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(snd.drop), snd.chosen, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(what), snd.drop, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), what, FALSE, FALSE, 0);

    GtkWidget *to = card("To");
    snd.to = gtk_combo_box_text_new();
    g_signal_connect(snd.to, "changed", G_CALLBACK(send_to_changed), NULL);
    gtk_box_pack_start(GTK_BOX(to), field("Recipient", "Paired contacts need no code", snd.to), FALSE, FALSE, 0);
    snd.addr = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(snd.addr), "IP or hostname, e.g. 192.168.1.20 or [2001:db8::7]:10000");
    gtk_box_pack_start(GTK_BOX(to), field("Address", "The receiver's IP or hostname", snd.addr), FALSE, FALSE, 0);
    GtkWidget *cr;
    snd.code_box = field("One-time code", "Same on both sides - share it in person or over a secure messenger",
                         (cr = code_row(&snd.code)));
    gtk_box_pack_start(GTK_BOX(to), snd.code_box, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), to, FALSE, FALSE, 0);

    GtkWidget *act = hbox(12);
    snd.err = label("", "error");
    snd.go = button("Send", "suggested-action", G_CALLBACK(send_go), NULL);
    busy_track(snd.go);
    gtk_box_pack_start(GTK_BOX(act), snd.err, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(act), snd.go, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), act, FALSE, FALSE, 0);

    static GtkTargetEntry targets[] = { { (char *)"text/uri-list", 0, 0 } };
    gtk_drag_dest_set(sw, GTK_DEST_DEFAULT_ALL, targets, 1, GDK_ACTION_COPY);
    g_signal_connect(sw, "drag-data-received", G_CALLBACK(on_drop), NULL);
    g_signal_connect(sw, "drag-motion", G_CALLBACK(on_drag_motion), NULL);
    g_signal_connect(sw, "drag-leave", G_CALLBACK(on_drag_leave), NULL);
    return sw;
}

static void send_refresh(void)
{
    char keep[ALIAS_LEN + 4] = "";
    const char *id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(snd.to));
    if (id) snprintf(keep, sizeof(keep), "%s", id);
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(snd.to));
    for (int i = 0; i < contact_count; i++) {
        if (!contacts[i].host[0]) continue;
        const mpcp_contact_t *c = &contacts[i];
        char hp[160];
        dt3_hostport(c->host, c->port, hp, sizeof(hp));
        char *cid = g_strconcat("c:", c->alias, NULL);
        char *txt = g_strdup_printf("%s  -  %s%s", c->alias, hp, c->paired ? "" : "  (needs a code)");
        gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(snd.to), cid, txt);
        g_free(cid);
        g_free(txt);
    }
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(snd.to), "x", "Someone else (one-time code)");
    if (!keep[0] || !gtk_combo_box_set_active_id(GTK_COMBO_BOX(snd.to), keep))
        gtk_combo_box_set_active(GTK_COMBO_BOX(snd.to), 0);
}

/* ---------------------------------------------------------------------
 * Receive
 * --------------------------------------------------------------------- */
static struct {
    GtkWidget *from, *code_box, *code, *addr_box, *addr, *all_box, *all, *dir_btn, *err, *go, *note;
    char dir[PATH_MAX];
} rcv;

/* From ids: "any", "c:<alias>" (wait for them), "f:<alias>" (collect from
 * their server), "x" (one-time code). */
static void recv_from_changed(GtkComboBox *cb, gpointer d)
{
    (void)d;
    const char *id = gtk_combo_box_get_active_id(cb);
    bool code = id && !strcmp(id, "x"), fetch = id && id[0] == 'f';
    gtk_widget_set_visible(rcv.code_box, code);
    gtk_widget_set_visible(rcv.addr_box, code);
    gtk_widget_set_visible(rcv.all_box, fetch);
    gtk_button_set_label(GTK_BUTTON(rcv.go), fetch ? "Collect" : "Start receiving");
    if (fetch) {
        char *t = g_strdup_printf("Connects to %s, which sends what it queued for you, oldest first. "
                                  "Its Server mode must be running.",
                                  id + 2);
        label_text(rcv.note, t);
        g_free(t);
    } else {
        label_text(rcv.note, "While it waits, your addresses show at the bottom: give the sender "
                                                "the right one (LAN at home, Internet otherwise).");
    }
    label_text(rcv.err, "");
}

static void recv_dir_label(void)
{
    gtk_button_set_label(GTK_BUTTON(rcv.dir_btn), rcv.dir);
}

static void recv_pick_dir(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    char *p = choose(GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER, "Where to save", rcv.dir);
    if (p) {
        snprintf(rcv.dir, sizeof(rcv.dir), "%s", p);
        recv_dir_label();
    }
    g_free(p);
}

static void recv_go(GtkButton *b, gpointer d)
{
    (void)b;
    (void)d;
    const char *why = NULL;
    job_t *j = g_new0(job_t, 1);
    j->op = OP_RECV;
    const char *id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(rcv.from));
    if (!id) why = "Choose who to receive from.";
    else if (!strcmp(id, "any")) j->any = true;
    else if (id[0] == 'c') {
        mpcp_contact_t *c = contact_find(id + 2);
        if (!c) why = "That contact is gone.";
        else {
            g_strlcpy(j->contact, c->alias, sizeof(j->contact));
            if (c->host[0]) g_strlcpy(j->peer, c->alias, sizeof(j->peer));
        }
    } else if (id[0] == 'f') {
        mpcp_contact_t *c = contact_find(id + 2);
        if (!c || !c->paired || !c->host[0]) why = "That contact is gone, or has no address.";
        else {
            j->op = OP_FETCH;
            j->all = gtk_switch_get_active(GTK_SWITCH(rcv.all));
            g_strlcpy(j->contact, c->alias, sizeof(j->contact));
        }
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
        char *a = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(rcv.addr))));
        snprintf(j->peer, sizeof(j->peer), "%s", a);
        g_free(a);
    }
    struct stat st;
    if (!why && stat(rcv.dir, &st) != 0 && mkdir_p(rcv.dir) != MPCP_OK) why = "Cannot create that folder.";
    else if (!why && access(rcv.dir, W_OK) != 0) why = "No permission to save in that folder.";
    label_text(rcv.err, why ? why : "");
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

static GtkWidget *build_receive(void)
{
    GtkWidget *col, *sw = page("Receive",
                               "Wait for a file from a paired contact or from anyone who has your one-time code, "
                               "or collect what a paired contact's server has queued for you.",
                               &col, NULL);
    GtkWidget *from = card("From");
    rcv.from = gtk_combo_box_text_new();
    g_signal_connect(rcv.from, "changed", G_CALLBACK(recv_from_changed), NULL);
    gtk_box_pack_start(GTK_BOX(from), field("Sender", NULL, rcv.from), FALSE, FALSE, 0);
    rcv.code_box = field("One-time code", "Make one for the sender, or type theirs",
                         code_row(&rcv.code));
    gtk_box_pack_start(GTK_BOX(from), rcv.code_box, FALSE, FALSE, 0);
    rcv.addr = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(rcv.addr), "Optional");
    rcv.addr_box = field("Sender's address", "Only if you are both behind routers without UPnP", rcv.addr);
    gtk_box_pack_start(GTK_BOX(from), rcv.addr_box, FALSE, FALSE, 0);
    rcv.all = gtk_switch_new();
    gtk_switch_set_active(GTK_SWITCH(rcv.all), TRUE);
    gtk_widget_set_halign(rcv.all, GTK_ALIGN_END);
    busy_track(rcv.all);
    rcv.all_box = field("Everything queued for me", "Off: only the oldest item", rcv.all);
    gtk_box_pack_start(GTK_BOX(from), rcv.all_box, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), from, FALSE, FALSE, 0);

    GtkWidget *where = card("Save to");
    rcv.dir_btn = button("", NULL, G_CALLBACK(recv_pick_dir), NULL);
    gtk_label_set_ellipsize(GTK_LABEL(gtk_bin_get_child(GTK_BIN(rcv.dir_btn))), PANGO_ELLIPSIZE_MIDDLE);
    busy_track(rcv.dir_btn);
    gtk_box_pack_start(GTK_BOX(where), field("Folder", "Folders arrive unpacked; nothing is ever overwritten",
                                             rcv.dir_btn),
                       FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), where, FALSE, FALSE, 0);

    GtkWidget *act = hbox(12);
    rcv.err = label("", "error");
    rcv.go = button("Start receiving", "suggested-action", G_CALLBACK(recv_go), NULL);
    busy_track(rcv.go);
    gtk_box_pack_start(GTK_BOX(act), rcv.err, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(act), rcv.go, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), act, FALSE, FALSE, 0);
    rcv.note = label("", "muted small");
    gtk_box_pack_start(GTK_BOX(col), rcv.note, FALSE, FALSE, 0);
    return sw;
}

static void recv_refresh(void)
{
    char keep[ALIAS_LEN + 4] = "";
    const char *id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(rcv.from));
    if (id) snprintf(keep, sizeof(keep), "%s", id);
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(rcv.from));
    mpcp_contact_t *paired[MAX_CONTACTS];
    int n = dt3_paired_list(paired, false);
    if (n) gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(rcv.from), "any", "Any paired contact");
    for (int i = 0; i < n; i++) {
        char *cid = g_strconcat("c:", paired[i]->alias, NULL);
        char *txt = g_strconcat("Only ", paired[i]->alias, NULL);
        gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(rcv.from), cid, txt);
        g_free(cid);
        g_free(txt);
    }
    for (int i = 0; i < n; i++) { /* collecting dials them: needs their address */
        if (!paired[i]->host[0]) continue;
        char *cid = g_strconcat("f:", paired[i]->alias, NULL);
        char *txt = g_strdup_printf("Collect from %s's server", paired[i]->alias);
        gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(rcv.from), cid, txt);
        g_free(cid);
        g_free(txt);
    }
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(rcv.from), "x", "Someone with a one-time code");
    if (!keep[0] || !gtk_combo_box_set_active_id(GTK_COMBO_BOX(rcv.from), keep))
        gtk_combo_box_set_active(GTK_COMBO_BOX(rcv.from), 0);
    if (!rcv.dir[0]) {
        snprintf(rcv.dir, sizeof(rcv.dir), "%s", g_cfg.download_dir);
        recv_dir_label();
    }
}

/* ---------------------------------------------------------------------
 * Contacts and pairing
 * --------------------------------------------------------------------- */
static GtkWidget *ct_list, *ct_ident;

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
    add_class(l, "items");
    return l;
}

static void list_empty(GtkWidget *list, const char *text)
{
    GtkWidget *row = gtk_list_box_row_new();
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
    gtk_container_add(GTK_CONTAINER(row), label(text, "muted"));
    gtk_list_box_insert(GTK_LIST_BOX(list), row, -1);
}

static GtkWidget *build_contacts(void)
{
    GtkWidget *col, *end, *sw = page("Contacts", NULL, &col, &end);
    GtkWidget *add = button("Add address", NULL, G_CALLBACK(contact_add), NULL);
    GtkWidget *pair = button("Pair a device", "suggested-action", G_CALLBACK(pair_open), NULL);
    busy_track(add);
    busy_track(pair);
    gtk_box_pack_start(GTK_BOX(end), add, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(end), pair, FALSE, FALSE, 0);
    ct_ident = label("", "muted");
    gtk_label_set_selectable(GTK_LABEL(ct_ident), TRUE);
    gtk_box_pack_start(GTK_BOX(col), ct_ident, FALSE, FALSE, 0);
    ct_list = item_list();
    busy_track(ct_list);
    gtk_box_pack_start(GTK_BOX(col), ct_list, FALSE, FALSE, 0);
    return sw;
}

static void contacts_refresh(void)
{
    uint8_t sk[64], pk[32];
    char t[160];
    if (dt3_identity(&g_cfg, sk, pk) == MPCP_OK) {
        char fp[20];
        dt3_id_fp(pk, fp);
        snprintf(t, sizeof(t), "This device's identity: %s  -  paired contacts see the same on their side.", fp);
        label_text(ct_ident, t);
    }
    sodium_memzero(sk, sizeof(sk));
    clear_list(ct_list);
    if (contact_count == 0)
        list_empty(ct_list, "No contacts yet. Pair a device once, then send to it without codes.");
    for (int i = 0; i < contact_count; i++) {
        mpcp_contact_t *c = &contacts[i];
        GtkWidget *row = gtk_list_box_row_new(), *h = hbox(12), *txt = vbox(3), *top = hbox(8);
        gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
        gtk_box_pack_start(GTK_BOX(top), label(c->alias, "strong"), FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(top), c->paired ? badge("paired", NULL) : badge("address only", "dim"), FALSE, FALSE,
                           0);
        gtk_box_pack_start(GTK_BOX(txt), top, FALSE, FALSE, 0);
        char hp[160] = "no address", fp[20], line[240];
        if (c->host[0]) dt3_hostport(c->host, c->port, hp, sizeof(hp));
        if (c->paired) {
            dt3_id_fp(c->pk, fp);
            snprintf(line, sizeof(line), "%s  ·  identity %s", hp, fp);
        } else {
            snprintf(line, sizeof(line), "%s  ·  needs a one-time code", hp);
        }
        GtkWidget *l = label(line, "muted small");
        gtk_label_set_selectable(GTK_LABEL(l), TRUE);
        gtk_box_pack_start(GTK_BOX(txt), l, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(h), txt, TRUE, TRUE, 0);
        char *alias = g_strdup(c->alias);
        GtkWidget *rm = button("Remove", "flat", G_CALLBACK(contact_remove), alias);
        GtkWidget *ed = button("Edit", "flat", G_CALLBACK(contact_edit), alias);
        g_object_set_data_full(G_OBJECT(row), "alias", alias, g_free);
        gtk_widget_set_valign(rm, GTK_ALIGN_CENTER);
        gtk_widget_set_valign(ed, GTK_ALIGN_CENTER);
        gtk_box_pack_end(GTK_BOX(h), rm, FALSE, FALSE, 0);
        gtk_box_pack_end(GTK_BOX(h), ed, FALSE, FALSE, 0);
        gtk_container_add(GTK_CONTAINER(row), h);
        gtk_list_box_insert(GTK_LIST_BOX(ct_list), row, -1);
    }
    gtk_widget_show_all(ct_list);
}

/* ---------------------------------------------------------------------
 * Server mode
 * --------------------------------------------------------------------- */
static GtkWidget *sv_list, *sv_go, *sv_dirs;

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
                "Server mode only accepts paired contacts, from the address stored for them.");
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
    gtk_box_pack_start(GTK_BOX(ob.card),
                       label("Files waiting for a contact. They collect them on their Receive page, oldest first; "
                             "collected files move to sent/.",
                             "muted small"),
                       FALSE, FALSE, 0);
    GtkWidget *bar = hbox(8);
    ob.who = gtk_combo_box_text_new();
    g_signal_connect(ob.who, "changed", G_CALLBACK(ob_who_changed), NULL);
    gtk_box_pack_start(GTK_BOX(bar), label("For", "strong"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), ob.who, FALSE, FALSE, 0);
    ob.add_dir = button("Add folder...", NULL, G_CALLBACK(ob_add), GINT_TO_POINTER(1));
    ob.add_file = button("Add files...", NULL, G_CALLBACK(ob_add), NULL);
    gtk_box_pack_end(GTK_BOX(bar), ob.add_dir, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(bar), ob.add_file, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(ob.card), bar, FALSE, FALSE, 0);
    ob.list = item_list();
    gtk_box_pack_start(GTK_BOX(ob.card), ob.list, FALSE, FALSE, 0);
    ob.copy_row = hbox(10);
    ob.copy_lbl = label("", "small");
    GtkWidget *stop = button("Stop", "flat", G_CALLBACK(ob_stop), NULL);
    gtk_box_pack_start(GTK_BOX(ob.copy_row), ob.copy_lbl, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(ob.copy_row), stop, FALSE, FALSE, 0);
    gtk_widget_show(ob.copy_lbl);
    gtk_widget_show(stop);
    gtk_widget_set_no_show_all(ob.copy_row, TRUE);
    gtk_box_pack_start(GTK_BOX(ob.card), ob.copy_row, FALSE, FALSE, 0);
    ob.err = label("", "error");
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

static GtkWidget *build_server(void)
{
    GtkWidget *col, *end, *sw = page("Server mode",
                                     "Leave this device running to receive from, and serve files to, your paired "
                                     "contacts. Only paired contacts get in, and only from their stored address. "
                                     "Everything received stays locked in the Inbox until you release it.",
                                     &col, &end);
    sv_go = button("Start server", "suggested-action", G_CALLBACK(server_toggle), NULL);
    gtk_box_pack_start(GTK_BOX(end), sv_go, FALSE, FALSE, 0);
    GtkWidget *who = card("Accepted contacts");
    sv_list = vbox(6);
    gtk_box_pack_start(GTK_BOX(who), sv_list, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), who, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), build_outbox(), FALSE, FALSE, 0);
    GtkWidget *fold = card("Folders");
    sv_dirs = label("", "muted small");
    gtk_label_set_selectable(GTK_LABEL(sv_dirs), TRUE);
    gtk_box_pack_start(GTK_BOX(fold), sv_dirs, FALSE, FALSE, 0);
    GtkWidget *row = hbox(8);
    gtk_box_pack_start(GTK_BOX(row), button("Open inbox folder", NULL, G_CALLBACK(server_open), "inbox"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), button("Open outbox folder", NULL, G_CALLBACK(server_open), "outbox"), FALSE, FALSE,
                       0);
    gtk_box_pack_start(GTK_BOX(fold), row, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), fold, FALSE, FALSE, 0);
    return sw;
}

static void server_refresh(void)
{
    clear_list(sv_list);
    mpcp_contact_t *list[MAX_CONTACTS];
    int n = dt3_paired_list(list, true);
    if (n == 0) gtk_box_pack_start(GTK_BOX(sv_list), label("None yet: pair a device under Contacts.", "muted"), FALSE,
                                   FALSE, 0);
    for (int i = 0; i < n; i++) {
        char hp[160], dir[PATH_MAX];
        dt3_hostport(list[i]->host, list[i]->port, hp, sizeof(hp));
        ob_dir(list[i]->alias, dir, sizeof(dir));
        int q = ob_scan(dir, NULL, OB_MAX, NULL);
        char *t = q ? g_strdup_printf("%s  -  %s  ·  %d queued", list[i]->alias, hp, q)
                    : g_strdup_printf("%s  -  %s", list[i]->alias, hp);
        gtk_box_pack_start(GTK_BOX(sv_list), label(t, NULL), FALSE, FALSE, 0);
        g_free(t);
    }
    gtk_widget_show_all(sv_list);
    char d[1400];
    snprintf(d, sizeof(d),
             "Received files: %s/inbox/<name>/  (locked)\nQueued files: %s/outbox/<name>/  (what the Outbox "
             "above shows; anything you put there yourself is served too)",
             g_cfg.server_dir, g_cfg.server_dir);
    label_text(sv_dirs, d);
    gtk_button_set_label(GTK_BUTTON(sv_go), busy_op == OP_SERVER ? "Stop server" : "Start server");
    gtk_widget_set_sensitive(sv_go, busy_op == OP_NONE || busy_op == OP_SERVER);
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
    GtkWidget *col, *end, *sw = page("Inbox", "Files received in server mode wait here, locked, until you release them.",
                                     &col, &end);
    gtk_box_pack_start(GTK_BOX(end), button("Refresh", NULL, G_CALLBACK(inbox_refresh_cb), NULL), FALSE, FALSE, 0);
    ib_list = item_list();
    busy_track(ib_list);
    gtk_box_pack_start(GTK_BOX(col), ib_list, FALSE, FALSE, 0);
    ib_items = g_new0(dt3_qitem_t, 256);
    return sw;
}

static void inbox_refresh(void)
{
    clear_list(ib_list);
    ib_n = dt3_inbox_scan(&g_cfg, ib_items, 256);
    if (ib_n == 0) list_empty(ib_list, "Nothing in quarantine.");
    for (int i = 0; i < ib_n; i++) {
        GtkWidget *row = gtk_list_box_row_new(), *h = hbox(12), *txt = vbox(3);
        gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
        gtk_box_pack_start(GTK_BOX(txt), label(ib_items[i].name, "strong"), FALSE, FALSE, 0);
        char sz[32], ts[64], line[200];
        human_size(ib_items[i].size, sz, sizeof(sz));
        GDateTime *dt = g_date_time_new_from_unix_local((gint64)ib_items[i].when);
        char *f = dt ? g_date_time_format(dt, "%Y-%m-%d %H:%M") : NULL;
        snprintf(ts, sizeof(ts), "%s", f ? f : "");
        g_free(f);
        if (dt) g_date_time_unref(dt);
        size_t nl = strlen(ib_items[i].name);
        bool folder = nl > 4 && !strcmp(ib_items[i].name + nl - 4, ".tar");
        snprintf(line, sizeof(line), "from %s  ·  %s%s  ·  %s", ib_items[i].alias, sz, folder ? " (folder)" : "", ts);
        gtk_box_pack_start(GTK_BOX(txt), label(line, "muted small"), FALSE, FALSE, 0);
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
}

/* ---------------------------------------------------------------------
 * Activity (the transaction log)
 * --------------------------------------------------------------------- */
static GtkWidget *lg_list, *lg_state;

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
    GtkWidget *col, *end, *sw = page("Activity",
                                     "Every transfer, pairing and refused attempt. Each entry is chained to the one "
                                     "before, so edits show up.",
                                     &col, &end);
    gtk_box_pack_start(GTK_BOX(end), button("Open folder", NULL, G_CALLBACK(log_open), NULL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(end), button("Verify", NULL, G_CALLBACK(log_verify), NULL), FALSE, FALSE, 0);
    lg_state = label("", "small");
    gtk_box_pack_start(GTK_BOX(col), lg_state, FALSE, FALSE, 0);
    lg_list = item_list();
    gtk_box_pack_start(GTK_BOX(col), lg_list, FALSE, FALSE, 0);
    return sw;
}

static void log_refresh(void)
{
    clear_list(lg_list);
    FILE *f = fopen(g_cfg.log_file, "r");
    GPtrArray *lines = g_ptr_array_new_with_free_func(g_free);
    if (f) {
        char line[2048];
        while (fgets(line, sizeof(line), f)) {
            line[strcspn(line, "\r\n")] = '\0';
            if (line[0]) g_ptr_array_add(lines, g_strdup(line));
            if (lines->len > 600) g_ptr_array_remove_range(lines, 0, 100);
        }
        fclose(f);
    }
    if (lines->len == 0) list_empty(lg_list, "Nothing yet.");
    for (guint i = lines->len; i-- > 0 && lines->len - i <= 300;) {
        const char *l = g_ptr_array_index(lines, i);
        char ts[40] = "", what[16] = "", peer[80], name[300], size[32], status[120], note[200], addr[80];
        sscanf(l, "%39s %15s", ts, what);
        log_field(l, "peer", peer, sizeof(peer));
        log_field(l, "name", name, sizeof(name));
        log_field(l, "size", size, sizeof(size));
        log_field(l, "status", status, sizeof(status));
        log_field(l, "note", note, sizeof(note));
        log_field(l, "addr", addr, sizeof(addr));
        char title[500];
        const char *nm = name[0] ? name : "(nothing)";
        bool nothing = strstr(note, "nothing queued") != NULL;
        if (!strcmp(what, "SEND") && nothing) snprintf(title, sizeof(title), "Nothing queued when %s asked", peer);
        else if (!strcmp(what, "RECV") && nothing) snprintf(title, sizeof(title), "Nothing queued for you on %s", peer);
        else if (!strcmp(what, "SEND")) snprintf(title, sizeof(title), "Sent %s to %s", nm, peer);
        else if (!strcmp(what, "RECV")) snprintf(title, sizeof(title), "Received %s from %s", nm, peer);
        else if (!strcmp(what, "QUEUE")) snprintf(title, sizeof(title), "Queued %s for %s", nm, peer);
        else if (!strcmp(what, "UNQUEUE")) snprintf(title, sizeof(title), "Took %s out of %s's queue", nm, peer);
        else if (!strcmp(what, "PAIR")) snprintf(title, sizeof(title), "Paired with %s", strcmp(peer, "-") ? peer : addr);
        else if (!strcmp(what, "RELEASE")) snprintf(title, sizeof(title), "Released %s (from %s)", nm, peer);
        else if (!strcmp(what, "DELETE")) snprintf(title, sizeof(title), "Deleted %s from quarantine", nm);
        else if (!strcmp(what, "REJECT")) snprintf(title, sizeof(title), "Refused a connection from %s", addr);
        else if (!strcmp(what, "TAMPER"))
            snprintf(title, sizeof(title), "Blocked meddling during the session with %s", strcmp(peer, "-") ? peer : addr);
        else snprintf(title, sizeof(title), "%s %s", what, nm);
        for (char *c = ts; *c; c++)
            if (*c == 'T') *c = ' ';
        size_t tl = strlen(ts);
        if (tl && ts[tl - 1] == 'Z') snprintf(ts + tl - 1, sizeof(ts) - tl + 1, " UTC");
        char sz[32] = "", sub[400];
        uint64_t bytes = strtoull(size, NULL, 10);
        if (bytes) human_size(bytes, sz, sizeof(sz));
        snprintf(sub, sizeof(sub), "%s%s%s%s%s", ts, sz[0] ? "  ·  " : "", sz, note[0] ? "  ·  " : "", note);
        bool tamper = !strcmp(what, "TAMPER"), ok = !strcmp(status, "OK") && !tamper;
        if (tamper) status[0] = '\0'; /* the note says it all */
        GtkWidget *row = gtk_list_box_row_new(), *h = hbox(12), *txt = vbox(3);
        gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
        GtkWidget *t = label(title, "strong");
        gtk_label_set_ellipsize(GTK_LABEL(t), PANGO_ELLIPSIZE_MIDDLE);
        gtk_label_set_line_wrap(GTK_LABEL(t), FALSE);
        gtk_box_pack_start(GTK_BOX(txt), t, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(txt), label(sub, "muted small"), FALSE, FALSE, 0);
        if (!ok && status[0]) gtk_box_pack_start(GTK_BOX(txt), label(status + (strncmp(status, "FAIL:", 5) ? 0 : 5),
                                                                     "error small"),
                                                 FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(h), txt, TRUE, TRUE, 0);
        gtk_box_pack_end(GTK_BOX(h), badge(ok ? "OK" : tamper ? "ALERT" : "FAILED", ok ? NULL : "fail"), FALSE, FALSE, 0);
        gtk_container_add(GTK_CONTAINER(row), h);
        gtk_list_box_insert(GTK_LIST_BOX(lg_list), row, -1);
    }
    g_ptr_array_unref(lines);
    gtk_widget_show_all(lg_list);
}

/* ---------------------------------------------------------------------
 * Settings
 * --------------------------------------------------------------------- */
static struct {
    GtkWidget *box, *profile, *profile_info, *dl, *port, *disc, *pad, *rate, *trip, *conf;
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
                 "The tripwire ends a session and wipes its keys when someone floods it with forged packets or the "
                 "path suddenly changes - signs of interception.",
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

static GtkWidget *build_settings(void)
{
    GtkWidget *col, *sw = page("Settings", "Saved as you change them. The terminal program uses the same settings.",
                               &col, NULL);
    GtkWidget *c = card("Privacy and speed");
    st.profile = gtk_combo_box_text_new();
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(st.profile), "default", "Default");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(st.profile), "fast", "Fast");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(st.profile), "stealth", "Stealth");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(st.profile), "lan", "LAN only");
    g_signal_connect(st.profile, "changed", G_CALLBACK(on_profile), NULL);
    GtkWidget *pv = vbox(4);
    st.profile_info = label("", "muted small");
    gtk_box_pack_start(GTK_BOX(pv), st.profile, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(pv), st.profile_info, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(c), field("Profile", "Sets the options below to a sensible mix", pv), FALSE, FALSE, 0);
    st.pad = gtk_switch_new();
    gtk_widget_set_halign(st.pad, GTK_ALIGN_END);
    g_signal_connect(st.pad, "notify::active", G_CALLBACK(on_switch), (gpointer) "pad_traffic");
    gtk_box_pack_start(GTK_BOX(c), field("Size padding", "Hides the exact size of what you send", st.pad), FALSE, FALSE, 0);
    st.trip = gtk_switch_new();
    gtk_widget_set_halign(st.trip, GTK_ALIGN_END);
    g_signal_connect(st.trip, "notify::active", G_CALLBACK(on_switch), (gpointer) "tripwire");
    gtk_box_pack_start(GTK_BOX(c), field("Tripwire", "Stop and wipe keys on signs of interception", st.trip), FALSE,
                       FALSE, 0);
    st.rate = gtk_spin_button_new_with_range(0, 1000000, 100);
    gtk_entry_set_width_chars(GTK_ENTRY(st.rate), 8);
    gtk_widget_set_halign(st.rate, GTK_ALIGN_END);
    g_signal_connect(st.rate, "value-changed", G_CALLBACK(on_rate), NULL);
    gtk_box_pack_start(GTK_BOX(c), field("Speed limit", "KB/s, 0 = no limit", st.rate), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), c, FALSE, FALSE, 0);

    c = card("Network");
    st.disc = gtk_combo_box_text_new();
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(st.disc), "stun", "Router (UPnP) + public address lookup (STUN)");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(st.disc), "upnp", "Router (UPnP) only - no third-party lookup");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(st.disc), "lan", "Local network only - no discovery traffic");
    g_signal_connect(st.disc, "changed", G_CALLBACK(on_disc), NULL);
    gtk_box_pack_start(GTK_BOX(c), field("Discovery", "How your internet address is found", st.disc), FALSE, FALSE, 0);
    st.port = gtk_spin_button_new_with_range(1024, 65535, 1);
    gtk_entry_set_width_chars(GTK_ENTRY(st.port), 6);
    gtk_widget_set_halign(st.port, GTK_ALIGN_END);
    g_signal_connect(st.port, "value-changed", G_CALLBACK(on_port), NULL);
    gtk_box_pack_start(GTK_BOX(c), field("UDP port", "Forward this port for incoming transfers", st.port), FALSE, FALSE,
                       0);
    gtk_box_pack_start(GTK_BOX(col), c, FALSE, FALSE, 0);

    c = card("Files");
    st.dl = button("", NULL, G_CALLBACK(on_dl), NULL);
    gtk_label_set_ellipsize(GTK_LABEL(gtk_bin_get_child(GTK_BIN(st.dl))), PANGO_ELLIPSIZE_MIDDLE);
    gtk_box_pack_start(GTK_BOX(c), field("Download folder", "Where received files go", st.dl), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), c, FALSE, FALSE, 0);

    c = card("About");
    st.conf = label("", "muted small");
    gtk_label_set_selectable(GTK_LABEL(st.conf), TRUE);
    gtk_box_pack_start(GTK_BOX(c), st.conf, FALSE, FALSE, 0);
    GtkWidget *row = hbox(8);
    GtkWidget *tb = button("Run self-test", NULL, G_CALLBACK(on_selftest), NULL);
    busy_track(tb);
    gtk_box_pack_start(GTK_BOX(row), tb, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), button("Open settings folder", NULL, G_CALLBACK(on_conf_open), NULL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(c), row, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), c, FALSE, FALSE, 0);
    st.box = col;
    busy_track(col);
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
    gtk_button_set_label(GTK_BUTTON(st.dl), g_cfg.download_dir);
    char p[512], t[1200];
    mpcp_config_path(p, sizeof(p));
    snprintf(t, sizeof(t), "Delta-T 4.0  ·  protocol v%d\nSettings: %s\nLog: %s", DT3_VERSION, p, g_cfg.log_file);
    label_text(st.conf, t);
    st.syncing = false;
}

/* ---------------------------------------------------------------------
 * Window
 * --------------------------------------------------------------------- */
static GtkWidget *side_info;

static void refresh_all(void)
{
    if (busy_op == OP_NONE) {
        send_refresh();
        recv_refresh();
        contacts_refresh();
        inbox_refresh();
    }
    server_refresh();
    outbox_refresh();
    log_refresh();
    settings_sync();
    char t[200];
    mpcp_contact_t *tmp[MAX_CONTACTS];
    snprintf(t, sizeof(t), "%d paired  ·  port %u\n%s profile", dt3_paired_list(tmp, false), g_cfg.port_base,
             g_cfg.profile);
    label_text(side_info, t);
}

static void on_nav(GtkListBox *lb, GtkListBoxRow *row, gpointer d)
{
    (void)lb;
    (void)d;
    if (!row) return;
    const char *name = g_object_get_data(G_OBJECT(row), "page");
    gtk_stack_set_visible_child_name(GTK_STACK(stack), name);
    if (!strcmp(name, "log") || !strcmp(name, "inbox")) {
        if (busy_op == OP_NONE) inbox_refresh();
        log_refresh();
    }
}

static void on_stack_page(GObject *o, GParamSpec *ps, gpointer d)
{
    (void)ps;
    (void)d;
    const char *name = gtk_stack_get_visible_child_name(GTK_STACK(o));
    GList *rows = gtk_container_get_children(GTK_CONTAINER(nav));
    for (GList *l = rows; l; l = l->next)
        if (name && !strcmp(g_object_get_data(l->data, "page"), name))
            gtk_list_box_select_row(GTK_LIST_BOX(nav), l->data);
    g_list_free(rows);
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
    GtkWidget *f = vbox(6);
    add_class(f, "footer");
    GtkWidget *row = hbox(10);
    f_dot = hbox(0);
    add_class(f_dot, "dot");
    gtk_widget_set_valign(f_dot, GTK_ALIGN_CENTER);
    f_status = label("Ready", "strong");
    gtk_label_set_line_wrap(GTK_LABEL(f_status), FALSE);
    f_detail = label("", "muted small");
    gtk_label_set_line_wrap(GTK_LABEL(f_detail), FALSE);
    gtk_label_set_ellipsize(GTK_LABEL(f_detail), PANGO_ELLIPSIZE_END);
    gtk_label_set_width_chars(GTK_LABEL(f_detail), 10);
    gtk_label_set_selectable(GTK_LABEL(f_detail), TRUE);
    gtk_widget_set_can_focus(f_detail, FALSE);
    f_rate = label("", "muted small");
    gtk_label_set_line_wrap(GTK_LABEL(f_rate), FALSE);
    gtk_widget_set_no_show_all(f_rate, TRUE);
    f_bar = gtk_progress_bar_new();
    gtk_widget_set_margin_bottom(f_bar, 8);
    gtk_widget_set_no_show_all(f_bar, TRUE);
    f_open = button("Show in folder", NULL, G_CALLBACK(on_open_saved), NULL);
    gtk_widget_set_no_show_all(f_open, TRUE);
    f_cancel = button("Cancel", "destructive-action", G_CALLBACK(on_cancel), NULL);
    gtk_widget_set_no_show_all(f_cancel, TRUE);
    GtkWidget *det = gtk_toggle_button_new_with_label("Details");
    add_class(det, "flat");
    g_signal_connect(det, "toggled", G_CALLBACK(on_details), NULL);
    gtk_box_pack_start(GTK_BOX(row), f_dot, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), f_status, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), f_detail, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(row), f_rate, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), f_open, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), f_cancel, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), det, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(f), f_bar, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(f), row, FALSE, FALSE, 0);
    f_addrs_row = hbox(10);
    gtk_box_pack_start(GTK_BOX(f_addrs_row), label("Your address", "muted small"), FALSE, FALSE, 0);
    f_addrs = label("", "small");
    gtk_label_set_selectable(GTK_LABEL(f_addrs), TRUE);
    gtk_box_pack_start(GTK_BOX(f_addrs_row), f_addrs, TRUE, TRUE, 0);
    gtk_widget_set_no_show_all(f_addrs_row, TRUE);
    GList *kids = gtk_container_get_children(GTK_CONTAINER(f_addrs_row));
    for (GList *k = kids; k; k = k->next) gtk_widget_show(k->data);
    g_list_free(kids);
    gtk_box_pack_start(GTK_BOX(f), f_addrs_row, FALSE, FALSE, 0);
    return f;
}

static GtkWidget *nav_row(const char *text, const char *page_name)
{
    GtkWidget *row = gtk_list_box_row_new();
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_container_add(GTK_CONTAINER(row), l);
    g_object_set_data(G_OBJECT(row), "page", (gpointer)page_name);
    return row;
}

static void build_window(GtkApplication *app)
{
    win = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(win), "Delta-T");
    gtk_window_set_default_size(GTK_WINDOW(win), 980, 680);
    gtk_window_set_position(GTK_WINDOW(win), GTK_WIN_POS_CENTER);
    g_signal_connect(win, "delete-event", G_CALLBACK(on_close), NULL);
    GtkWidget *hb = gtk_header_bar_new();
    gtk_header_bar_set_title(GTK_HEADER_BAR(hb), "Delta-T");
    gtk_header_bar_set_show_close_button(GTK_HEADER_BAR(hb), TRUE);
    gtk_window_set_titlebar(GTK_WINDOW(win), hb);

    GtkWidget *root = hbox(0);
    GtkWidget *side = vbox(0);
    add_class(side, "sidebar");
    gtk_widget_set_size_request(side, 210, -1);
    GtkWidget *brand = hbox(10);
    gtk_widget_set_margin_start(brand, 22);
    gtk_widget_set_margin_top(brand, 20);
    gtk_widget_set_margin_bottom(brand, 18);
    GtkWidget *logo = gtk_drawing_area_new();
    gtk_widget_set_size_request(logo, 30, 30);
    g_signal_connect(logo, "draw", G_CALLBACK(on_logo_draw), NULL);
    gtk_box_pack_start(GTK_BOX(brand), logo, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(brand), label("Delta-T", "brand"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(side), brand, FALSE, FALSE, 0);
    nav = gtk_list_box_new();
    static const char *const pages[][2] = { { "Send", "send" },       { "Receive", "receive" },
                                            { "Contacts", "contacts" }, { "Server mode", "server" },
                                            { "Inbox", "inbox" },     { "Activity", "log" },
                                            { "Settings", "settings" } };
    for (size_t i = 0; i < G_N_ELEMENTS(pages); i++)
        gtk_list_box_insert(GTK_LIST_BOX(nav), nav_row(pages[i][0], pages[i][1]), -1);
    g_signal_connect(nav, "row-selected", G_CALLBACK(on_nav), NULL);
    gtk_box_pack_start(GTK_BOX(side), nav, TRUE, TRUE, 0);
    side_info = label("", "muted small");
    gtk_widget_set_margin_start(side_info, 22);
    gtk_widget_set_margin_bottom(side_info, 16);
    gtk_box_pack_end(GTK_BOX(side), side_info, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(root), side, FALSE, FALSE, 0);

    GtkWidget *main = vbox(0);
    stack = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(stack), GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(GTK_STACK(stack), 120);
    gtk_stack_add_named(GTK_STACK(stack), build_send(), "send");
    gtk_stack_add_named(GTK_STACK(stack), build_receive(), "receive");
    gtk_stack_add_named(GTK_STACK(stack), build_contacts(), "contacts");
    gtk_stack_add_named(GTK_STACK(stack), build_server(), "server");
    gtk_stack_add_named(GTK_STACK(stack), build_inbox(), "inbox");
    gtk_stack_add_named(GTK_STACK(stack), build_log(), "log");
    gtk_stack_add_named(GTK_STACK(stack), build_settings(), "settings");
    g_signal_connect(stack, "notify::visible-child-name", G_CALLBACK(on_stack_page), NULL);
    gtk_box_pack_start(GTK_BOX(main), stack, TRUE, TRUE, 0);

    details_rev = gtk_revealer_new();
    gtk_revealer_set_transition_type(GTK_REVEALER(details_rev), GTK_REVEALER_TRANSITION_TYPE_SLIDE_UP);
    GtkWidget *dsw = gtk_scrolled_window_new(NULL, NULL);
    gtk_widget_set_size_request(dsw, -1, 200);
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
    gtk_box_pack_start(GTK_BOX(root), main, TRUE, TRUE, 0);
    gtk_container_add(GTK_CONTAINER(win), root);

    gtk_widget_show_all(win);
    gtk_widget_hide(snd.chosen);
    gtk_list_box_select_row(GTK_LIST_BOX(nav), gtk_list_box_get_row_at_index(GTK_LIST_BOX(nav), 0));
    refresh_all();
    status_set(NULL, "Ready", "");
    send_to_changed(GTK_COMBO_BOX(snd.to), NULL);
    recv_from_changed(GTK_COMBO_BOX(rcv.from), NULL);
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
