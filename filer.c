// filer.c - ファイラーのコマンド・ファジー検索・メインループ・進捗表示
#include "sshftp.h"

// ===== 進捗スピナー ============================================
typedef struct {
    volatile int   active;       // 0=停止, 1=回転中
    volatile int   rows;         // ステータス行
    volatile LONGLONG bytes;     // いまの項目の転送済みバイト数（atomic 加算用）
    volatile LONGLONG total;     // 全体の転送済みバイト数（速度・結果表示用）
    ULONGLONG      t0;           // 開始時刻（GetTickCount64）
    char           label[256];   // 表示ラベル（操作+ファイル名）
    HANDLE         thread;
    CRITICAL_SECTION cs;
} ProgressState;

static ProgressState g_prog;

// 120ms ごとに最下行へ " | ラベル  転送量" を書く（out_begin していないスレッドなので直接書かれる）
static DWORD WINAPI progress_thread(LPVOID arg) {
    (void)arg;
    static const char *frames[] = { "|", "/", "-", "\\" };
    int fi = 0;
    while (1) {
        Sleep(120);
        EnterCriticalSection(&g_prog.cs);
        if (!g_prog.active) { LeaveCriticalSection(&g_prog.cs); break; }
        LONGLONG b = g_prog.bytes, tot = g_prog.total;
        ULONGLONG ms = GetTickCount64() - g_prog.t0;
        char lbl[256]; safe_copy(lbl, sizeof(lbl), g_prog.label);
        int rows = g_prog.rows;
        LeaveCriticalSection(&g_prog.cs);

        char bstr[80] = "";
        if (b > 0) {
            char bs[32], rs[32] = "";
            fmt_size((uint64_t)b, bs, sizeof(bs));
            if (ms >= 500 && tot > 0) fmt_size((uint64_t)(tot * 1000 / (LONGLONG)ms), rs, sizeof(rs));
            snprintf(bstr, sizeof(bstr), "  %s%s%s%s", bs, rs[0] ? "  " : "", rs, rs[0] ? "/s" : "");
        }
        wprintf2(ESC "[%d;1H" ESC "[2K" C_YEL " %s %s%s" RESET, rows, frames[fi], lbl, bstr);
        fi = (fi + 1) % 4;
    }
    return 0;
}

static void progress_start(int rows, const char *label) {
    EnterCriticalSection(&g_prog.cs);
    g_prog.active = 1;
    g_prog.rows   = rows;
    g_prog.bytes  = 0;
    g_prog.total  = 0;
    g_prog.t0     = GetTickCount64();
    safe_copy(g_prog.label, sizeof(g_prog.label), label);
    LeaveCriticalSection(&g_prog.cs);
    g_prog.thread = CreateThread(NULL, 0, progress_thread, NULL, 0, NULL);
}

static void progress_set_label(const char *label) {
    EnterCriticalSection(&g_prog.cs);
    safe_copy(g_prog.label, sizeof(g_prog.label), label);
    g_prog.bytes = 0;
    LeaveCriticalSection(&g_prog.cs);
}

void progress_add_bytes(LONGLONG n) {
    InterlockedExchangeAdd64(&g_prog.bytes, n);
    InterlockedExchangeAdd64(&g_prog.total, n);
}

static void progress_stop(void) {
    EnterCriticalSection(&g_prog.cs);
    g_prog.active = 0;
    LeaveCriticalSection(&g_prog.cs);
    if (g_prog.thread) {
        WaitForSingleObject(g_prog.thread, 1000);
        CloseHandle(g_prog.thread);
        g_prog.thread = NULL;
    }
}

// ===== 確認ダイアログの本文組み立て ===========================
#define DLG_MAX_LINES 20
typedef struct {
    char        buf[DLG_MAX_LINES][1100];
    const char *ptr[DLG_MAX_LINES];
    int         n;
} DlgLines;

static void dlg_add(DlgLines *d, const char *fmt, ...) {
    if (d->n >= DLG_MAX_LINES) return;
    va_list ap; va_start(ap, fmt);
    vsnprintf(d->buf[d->n], sizeof(d->buf[0]), fmt, ap);
    va_end(ap);
    d->ptr[d->n] = d->buf[d->n];
    d->n++;
}

// 対象の概要行と一覧を追加する。exists（NULL 可）が立っている項目には [exists] を付ける。
// reserve: 一覧以外に必要な行数（画面に収まるよう一覧の件数を絞る）
static void dlg_add_items(DlgLines *d, const char *verb, FilerEntry *const *items, int n,
                          const int *exists, int rows, int reserve) {
    int nfiles = 0, ndirs = 0;
    uint64_t bytes = 0;
    for (int i = 0; i < n; i++) {
        if (items[i]->is_dir) ndirs++; else { nfiles++; bytes += items[i]->size; }
    }
    char sz[32];
    if (n == 1) {
        const FilerEntry *e = items[0];
        const char *ex = (exists && exists[0]) ? "  [exists]" : "";
        if (e->is_dir) dlg_add(d, "%s: %.500s/  <DIR>%s", verb, e->name, ex);
        else { fmt_size(e->size, sz, sizeof(sz)); dlg_add(d, "%s: %.500s  (%s)%s", verb, e->name, sz, ex); }
        return;
    }
    char sum[128];
    fmt_size(bytes, sz, sizeof(sz));
    if (nfiles && ndirs) snprintf(sum, sizeof(sum), "%d files (%s), %d dirs", nfiles, sz, ndirs);
    else if (nfiles)     snprintf(sum, sizeof(sum), "%d files (%s)", nfiles, sz);
    else                 snprintf(sum, sizeof(sum), "%d dirs", ndirs);
    dlg_add(d, "%s %d items: %s", verb, n, sum);
    // 一覧: 画面の高さ（枠 5 行 + 概要 + reserve）から表示件数を決める
    int maxlist = rows - 5 - 1 - reserve - 1;  // -1 は "... and N more" 用
    if (maxlist > 8) maxlist = 8;
    if (maxlist > DLG_MAX_LINES - d->n - reserve - 1) maxlist = DLG_MAX_LINES - d->n - reserve - 1;
    int shown = 0;
    for (int i = 0; i < n && shown < maxlist; i++, shown++) {
        const FilerEntry *e = items[i];
        if (e->is_dir) safe_copy(sz, sizeof(sz), "<DIR>");
        else fmt_size(e->size, sz, sizeof(sz));
        dlg_add(d, "  %.400s%s  %s%s", e->name, e->is_dir ? "/" : "", sz,
                (exists && exists[i]) ? "  [exists]" : "");
    }
    if (shown < n) dlg_add(d, "  ... and %d more", n - shown);
}

// ---- 結果のダイアログ ----------------------------------------
// 失敗した項目（名前と理由）。対象の FilerEntry は再読み込みやクリップボードの詰め直しで変わるので写しを持つ
typedef struct { char name[300]; char why[300]; } FailItem;
static FailItem g_fails[FILER_MAX];
static int      g_nfail;

static void fail_add(const FilerEntry *e, const char *why) {
    if (g_nfail >= FILER_MAX) return;
    FailItem *f = &g_fails[g_nfail++];
    snprintf(f->name, sizeof(f->name), "%.290s%s", e->name, e->is_dir ? "/" : "");
    safe_copy(f->why, sizeof(f->why), why && why[0] ? why : "Failed");
}

// 本文 d に失敗の一覧（1 件 2 行: 名前・理由。画面に収まるぶんだけ）を足し、[O]K だけのダイアログを出す。
// 失敗がなければ ok_title の緑枠、あれば赤枠（全部失敗なら Failed）
static void result_dialog(DlgLines *d, int done, const char *ok_title) {
    if (g_nfail) {
        dlg_add(d, "");
        dlg_add(d, "!! %d failed:", g_nfail);
        int room = g_fu.rows - 5 - d->n - 1;
        if (room > DLG_MAX_LINES - d->n - 1) room = DLG_MAX_LINES - d->n - 1;
        int shown = 0;
        while (shown < g_nfail && (shown + 1) * 2 <= room) {
            dlg_add(d, "  %s", g_fails[shown].name);
            dlg_add(d, "    %s", g_fails[shown].why);
            shown++;
        }
        if (shown < g_nfail) dlg_add(d, "  ... and %d more", g_nfail - shown);
    }
    static const char *const okb[] = { "[O]K" };
    static const int okk[] = { 'o' };
    const char *title = g_nfail ? (done ? "Finished with errors" : "Failed") : ok_title;
    filer_draw();
    choose_dialog(g_fu.cols, g_fu.rows, g_nfail ? C_ERR : C_OK, title, d->ptr, d->n, okb, okk, 1, 'o', 'o');
}

// ---- 入力欄（コマンド行） ------------------------------------
// ESC で 0（キャンセル）、Enter で 1（確定）。全角もそのまま入力できる
static int filer_input(const char *prompt, char *buf, size_t sz, const char *def) {
    safe_copy(buf, sz, def ? def : "");
    g_key_raw = 1;
    int ok = 0;
    filer_draw();
    while (1) {
        int rows = g_fu.rows, cols = g_fu.cols;
        const char *hint = " Enter:OK  ESC:Cancel ";
        int pw = utf8_str_width(prompt);
        int avail = cols - 3 - pw;
        const char *shown = buf;  // 長いときは末尾が見えるように先頭を省く
        while (*shown && utf8_str_width(shown) > avail - 1) { unsigned cp; shown += utf8_next(shown, &cp); }
        out_begin();
        move_xy(rows, 1); wprint(ESC "[2K");
        move_xy(rows, 2); wprint(C_BOLD); wprint(prompt); wprint(RESET);
        wprint(shown);
        int cx = 2 + pw + utf8_str_width(shown);
        int hx = cols - (int)strlen(hint);
        if (cx + 2 < hx) { move_xy(rows, hx); wprint(C_DIM); wprint(hint); wprint(RESET); }
        move_xy(rows, cx);
        wprint(ESC "[?25h");
        out_end();

        int key = read_key();
        if (key == KEY_ESC || key == KEY_HOTKEY || key == 0) break;
        if (key == KEY_ENTER) { ok = 1; break; }
        if (key == KEY_RESIZE) { wprint(CLEAR); filer_draw(); continue; }
        size_t cur = strlen(buf);   // カーソルは常に末尾
        line_edit(buf, sz, &cur, key);
    }

    g_key_raw = 0;
    wprint(ESC "[?25l");
    return ok;
}

// ---- メニュー（Helix の which-key 風） -----------------------
typedef struct { int key; const char *label; } MenuItem;

// 右下に items を出して 1 キー待ち、選ばれた項目のキーを返す（一覧にないキー・ESC・枠外のクリックは 0）
static int menu_popup(const char *title, const char *pending, const MenuItem *items, int n) {
    safe_copy(g_fu.pending, sizeof(g_fu.pending), pending);
    int result = 0;
    while (1) {
        filer_draw();
        int lw = 0;
        for (int i = 0; i < n; i++) if ((int)strlen(items[i].label) > lw) lw = (int)strlen(items[i].label);
        int inner = lw + 5;                              // " k  label "
        if ((int)strlen(title) + 4 > inner) inner = (int)strlen(title) + 4;
        int w = inner + 2, h = n + 2;
        int y = g_fu.rows - 1 - h, x = g_fu.cols - w;
        if (y < 1) y = 1;
        if (x < 1) x = 1;
        out_begin();
        move_xy(y, x);
        wprint(C_TITLE "+- " C_HELP); wprint(title); wprint(RESET C_TITLE " ");
        put_dashes(inner - 3 - (int)strlen(title)); wprint("+" RESET);
        for (int i = 0; i < n; i++) {
            move_xy(y + 1 + i, x);
            wprintf2(C_TITLE "|" RESET " " C_YEL "%c" RESET "  ", items[i].key);
            wprint_w(items[i].label, inner - 4);
            wprint(C_TITLE "|" RESET);
        }
        move_xy(y + h - 1, x);
        wprint(C_TITLE "+"); put_dashes(inner); wprint("+" RESET);
        out_end();

        int key = read_key();
        if (key == KEY_RESIZE) { wprint(CLEAR); continue; }
        if (key == KEY_HOTKEY) { g_fu.quit = 1; break; }
        if (key == KEY_MOUSE) {  // 項目のクリックで選ぶ。それ以外のマウス操作は閉じるだけ
            if (g_mouse.button == 1 && g_mouse.x > x && g_mouse.x < x + w - 1 &&
                g_mouse.y > y && g_mouse.y < y + h - 1)
                result = items[g_mouse.y - y - 1].key;
            break;
        }
        for (int i = 0; i < n; i++) if (items[i].key == key) result = key;
        break;
    }
    g_fu.pending[0] = '\0';
    return result;
}

// ---- 各コマンド ----------------------------------------------
static void go_parent(void) {
    FilerPane *p = AP;
    char parent[1024], came[512];
    if (!path_parent(p->is_remote, p->path, parent, sizeof(parent), came, sizeof(came))) return;
    if (pane_cd(p, parent) == 0) pane_select_name(p, came);  // 今いたフォルダにカーソルを合わせる
}

static void open_selected(void) {
    FilerPane *p = AP;
    FilerEntry *e = pane_sel(p);
    if (!e) return;
    if (entry_is_parent(e)) { go_parent(); return; }
    if (!e->is_dir) { fmsg(0, "%s is not a folder (c / x, then p in the other pane to transfer)", e->name); return; }
    char path[1600];
    path_join(p->is_remote, p->path, e->name, path, sizeof(path));
    pane_cd(p, path);
}

static void go_home(void) {
    FilerPane *p = AP;
    pane_cd(p, p->is_remote ? g_fu.rhome : g_fu.lhome);
}
static void go_root(void) {
    FilerPane *p = AP;
    pane_cd(p, p->is_remote ? "/" : "");  // ローカルのルートはドライブ一覧
}

static void goto_menu(void) {
    static const MenuItem items[] = {
        {'g', "Top"}, {'e', "End"},
        {'t', "Screen top"}, {'c', "Screen center"}, {'b', "Screen bottom"},
        {'h', "Home (~)"}, {'/', "Root (local: drives)"},
    };
    FilerPane *p = AP;
    int shown = p->count - p->scroll;
    if (shown > g_fu.vis) shown = g_fu.vis;
    switch (menu_popup("Goto", "g", items, (int)(sizeof(items) / sizeof(items[0])))) {
    case 'g': jump_cursor(p, 0); break;
    case 'e': jump_cursor(p, p->count - 1); break;
    case 't': jump_cursor(p, p->scroll); break;
    case 'c': jump_cursor(p, p->scroll + (shown - 1) / 2); break;
    case 'b': jump_cursor(p, p->scroll + shown - 1); break;
    case 'h': go_home(); break;
    case '/': go_root(); break;
    }
}

// アクティブなペインのマーク（なければ選択中の 1 件）を clip に入れる。入れた件数（0 ならメッセージ済み）
static int clip_fill(FilerClip *clip, int cut) {
    FilerPane *p = AP;
    if (is_drive_list(p)) { fmsg(1, "Drives cannot be copied. Open a folder first."); return 0; }
    static FilerEntry *tg[FILER_MAX];
    int n = pane_targets(p, tg);
    if (!n) { fmsg(1, "Nothing selected"); return 0; }
    clip->count = n; clip->cut = cut; clip->is_remote = p->is_remote;
    safe_copy(clip->dir, sizeof(clip->dir), p->path);
    for (int i = 0; i < n; i++) { clip->items[i] = *tg[i]; clip->items[i].marked = 0; }
    return n;
}

// :copy / :cut: 覚えるだけ（p で貼り付け）。マークは外す
static void clip_set(int cut) {
    int n = clip_fill(&g_clip, cut);
    if (!n) return;
    clear_marks(AP);
    if (n == 1) fmsg(0, "%s %s - press p in the destination folder", cut ? "Cut:" : "Copied:", g_clip.items[0].name);
    else        fmsg(0, "%s %d items - press p in the destination folder", cut ? "Cut" : "Copied", n);
}

// clip の項目を p のフォルダへコピー / 移動する（確認ダイアログあり。ローカル↔リモートの転送も）。
// 移動できたものは clip から外す
static int transfer_items(FilerClip *clip, FilerPane *p) {
    if (is_drive_list(p)) { fmsg(1, "Open a folder first (cannot paste into the drive list)"); return 0; }
    int sr = clip->is_remote, dr = p->is_remote, cut = clip->cut, n = clip->count;
    int same_dir = sr == dr && path_eq(dr, clip->dir, p->path);
    if (same_dir && cut) { fmsg(1, "Already in this folder"); return 0; }

    static char dname[FILER_MAX][512];
    static int exists[FILER_MAX], bad[FILER_MAX], okd[FILER_MAX];
    static FilerEntry *items[FILER_MAX];
    int nex = 0, nbad = 0;
    for (int i = 0; i < n; i++) {
        FilerEntry *e = &clip->items[i];
        char src[1600], dst[1600];
        items[i] = e; exists[i] = bad[i] = okd[i] = 0;
        if (same_dir) { unique_copy_name(dr, p->path, e->name, e->is_dir, dname[i], sizeof(dname[i])); continue; }
        safe_copy(dname[i], sizeof(dname[i]), e->name);
        path_join(sr, clip->dir, e->name, src, sizeof(src));
        path_join(dr, p->path, e->name, dst, sizeof(dst));
        if (sr == dr && e->is_dir && path_within(dr, p->path, src)) { bad[i] = 1; nbad++; continue; }
        exists[i] = fs_stat(dr, dst, NULL);
        nex += exists[i];
    }

    // 確認（対象一覧・コピー元・コピー先・上書きの有無）
    const char *verb = cut ? "Move" : "Copy";
    static DlgLines dl; dl.n = 0;
    dlg_add_items(&dl, verb, items, n, exists, g_fu.rows, 6);
    dlg_add(&dl, "");
    dlg_add(&dl, "From: [%s] %.1000s", sr ? "Remote" : "Local", clip->dir);
    dlg_add(&dl, "To:   [%s] %.1000s", dr ? "Remote" : "Local", p->path);
    if (nex || nbad || cut || same_dir) dlg_add(&dl, "");
    if (nex)  dlg_add(&dl, "!! %d item%s already exist%s here.", nex, nex == 1 ? "" : "s", nex == 1 ? "s" : "");
    if (nbad) dlg_add(&dl, "!! %d folder%s cannot go into itself (skipped).", nbad, nbad == 1 ? "" : "s");
    if (same_dir) dlg_add(&dl, "Same folder: copies get a _copy name.");
    else if (cut && !nex) dlg_add(&dl, "Source will be removed after transfer.");
    int mode = 'y';
    if (nex) {
        static const char *const lb[] = { "[O]verwrite", "[S]kip existing", "[C]ancel" };
        static const int ky[] = { 'o', 's', 'c' };
        mode = choose_dialog(g_fu.cols, g_fu.rows, C_ERR, cut ? "Move & Overwrite?" : "Copy & Overwrite?",
                             dl.ptr, dl.n, lb, ky, 3, 'c', 'c');
        if (mode == 'c') { fmsg(0, "Canceled"); return 0; }
    } else if (!confirm_dialog(g_fu.cols, g_fu.rows, cut ? C_YEL : C_TITLE,
                               cut ? "Move?" : "Copy?", dl.ptr, dl.n)) {
        fmsg(0, "Canceled"); return 0;
    }
    filer_draw();  // ダイアログを消す

    int done = 0, failed = nbad, skipped = 0, started = 0;
    g_nfail = 0;
    for (int i = 0; i < n; i++) {
        if (bad[i]) { fail_add(items[i], "Cannot copy a folder into itself"); continue; }
        if (exists[i] && mode == 's') { skipped++; continue; }
        FilerEntry *e = items[i];
        char src[1600], dst[1600], lbl[320];
        path_join(sr, clip->dir, e->name, src, sizeof(src));
        path_join(dr, p->path, dname[i], dst, sizeof(dst));
        if (n > 1) snprintf(lbl, sizeof(lbl), "%s [%d/%d] %.200s", verb, i + 1, n, e->name);
        else       snprintf(lbl, sizeof(lbl), "%s: %.200s", verb, e->name);
        if (!started) { progress_start(g_fu.rows, lbl); started = 1; }
        else progress_set_label(lbl);
        // 上書き: 種類が違うとき・同じ側での移動（名前の付け替え）は先に消す
        if (exists[i]) {
            int ddir = 0;
            if (fs_stat(dr, dst, &ddir) && (ddir != e->is_dir || (cut && sr == dr)))
                fs_delete(dr, dst, ddir, 0);
        }
        int rc;
        fs_err_clear();
        if (cut && sr == dr) {
            rc = fs_rename(dr, src, dst);
            if (rc != 0 && !dr) {  // 別ドライブのフォルダなど: コピーしてから消す
                fs_err_clear();
                rc = fs_copy(sr, src, dr, dst, e->is_dir);
                if (rc == 0) rc = fs_delete(sr, src, e->is_dir, e->is_link);
            }
        } else {
            rc = fs_copy(sr, src, dr, dst, e->is_dir);
            if (rc == 0 && cut) rc = fs_delete(sr, src, e->is_dir, e->is_link);
        }
        if (rc == 0) { done++; okd[i] = 1; }
        else { failed++; fail_add(e, g_fs_err); }
    }
    LONGLONG total = g_prog.total;
    ULONGLONG ms = started ? GetTickCount64() - g_prog.t0 : 0;
    if (started) progress_stop();

    int first = -1;
    for (int i = 0; i < n; i++) if (okd[i]) { first = i; break; }
    char first_name[512] = "";
    if (first >= 0) safe_copy(first_name, sizeof(first_name), dname[first]);
    if (cut) {  // 移動できたものはクリップボードから外す（失敗・飛ばしたものは p でやり直せる）
        int k = 0;
        for (int i = 0; i < n; i++) if (!okd[i]) clip->items[k++] = clip->items[i];
        clip->count = k;
    }
    pane_reload(&g_panes[0]);
    pane_reload(&g_panes[1]);
    if (first_name[0]) pane_select_name(p, first_name);
    char sk[32] = "";
    if (skipped) snprintf(sk, sizeof(sk), ", %d skipped", skipped);
    if (failed) fmsg(1, "%s: %d done, %d failed%s", verb, done, failed, sk);
    else        fmsg(0, "%s %d item%s%s", cut ? "Moved" : "Copied", done, done == 1 ? "" : "s", sk);

    // 結果のダイアログ（件数・量・時間・速度、失敗があればその項目と理由）
    dl.n = 0;
    char ts[32], amt[96] = "";
    fmt_size((uint64_t)total, ts, sizeof(ts));
    if (total > 0) {
        char rs[32];
        fmt_size((uint64_t)(ms ? total * 1000 / (LONGLONG)ms : total), rs, sizeof(rs));
        snprintf(amt, sizeof(amt), "  (%s in %.1fs, %s/s)", ts, ms / 1000.0, rs);
    }
    dlg_add(&dl, "%s %d of %d item%s%s", cut ? "Moved" : "Copied", done, n, n == 1 ? "" : "s", amt);
    if (skipped) dlg_add(&dl, "Skipped %d existing item%s", skipped, skipped == 1 ? "" : "s");
    dlg_add(&dl, "");
    dlg_add(&dl, "From: [%s] %.1000s", sr ? "Remote" : "Local", clip->dir);
    dlg_add(&dl, "To:   [%s] %.1000s", dr ? "Remote" : "Local", p->path);
    result_dialog(&dl, done, cut ? "Move complete" : "Copy complete");
    return 1;
}

// p: :copy / :cut で覚えたものをアクティブなペインのフォルダへ貼り付ける
static void paste_clip(void) {
    if (!g_clip.count) { fmsg(1, "Nothing to paste (:copy / :cut first)"); return; }
    transfer_items(&g_clip, AP);
}

// c / x: マーク（なければ選択中の 1 件）を反対側のペインのフォルダへコピー / 移動する（確認あり）。
// 実行したらマークを外す（取り消したら残す）
static void transfer_to_other(int cut) {
    static FilerClip tmp;
    if (!clip_fill(&tmp, cut)) return;
    FilerPane *src = AP;
    if (transfer_items(&tmp, &g_panes[1 - g_fu.active])) clear_marks(src);
}

// d: 削除（マーク全部か選択中の 1 件。要確認）
static void delete_selected(void) {
    FilerPane *p = AP;
    if (is_drive_list(p)) { fmsg(1, "Drives cannot be deleted"); return; }
    static FilerEntry *tg[FILER_MAX];
    int n = pane_targets(p, tg);
    if (!n) { fmsg(1, "Nothing selected"); return; }
    static DlgLines dl; dl.n = 0;
    dlg_add_items(&dl, "Delete", tg, n, NULL, g_fu.rows, 4);
    dlg_add(&dl, "");
    dlg_add(&dl, "From: [%s] %.1000s", p->is_remote ? "Remote" : "Local", p->path);
    dlg_add(&dl, "");
    dlg_add(&dl, "!! This cannot be undone.%s", p->is_remote ? "" : " (not moved to Recycle Bin)");
    if (!confirm_dialog(g_fu.cols, g_fu.rows, C_ERR, "Delete?", dl.ptr, dl.n)) { fmsg(0, "Canceled"); return; }
    filer_draw();
    int done = 0, failed = 0;
    g_nfail = 0;
    ULONGLONG t0 = GetTickCount64();
    for (int i = 0; i < n; i++) {
        FilerEntry *e = tg[i];
        char path[1600], lbl[320];
        path_join(p->is_remote, p->path, e->name, path, sizeof(path));
        if (n > 1) snprintf(lbl, sizeof(lbl), "Delete [%d/%d] %.200s", i + 1, n, e->name);
        else       snprintf(lbl, sizeof(lbl), "Delete: %.200s", e->name);
        if (i == 0) progress_start(g_fu.rows, lbl); else progress_set_label(lbl);
        fs_err_clear();
        if (fs_delete(p->is_remote, path, e->is_dir, e->is_link) == 0) done++;
        else { failed++; fail_add(e, g_fs_err); }
    }
    progress_stop();
    ULONGLONG ms = GetTickCount64() - t0;
    pane_reload(p);
    FilerPane *o = &g_panes[1 - g_fu.active];
    if (o->is_remote == p->is_remote) pane_reload(o);
    if (failed) fmsg(1, "Delete: %d done, %d failed", done, failed);
    else        fmsg(0, "Deleted %d item%s", done, done == 1 ? "" : "s");

    // 結果のダイアログ（件数・時間、失敗があればその項目と理由）
    dl.n = 0;
    dlg_add(&dl, "Deleted %d of %d item%s  (%.1fs)", done, n, n == 1 ? "" : "s", ms / 1000.0);
    dlg_add(&dl, "");
    dlg_add(&dl, "From: [%s] %.1000s", p->is_remote ? "Remote" : "Local", p->path);
    result_dialog(&dl, done, "Delete complete");
}

static int bad_name(const char *name) {
    if (strpbrk(name, "/\\")) { fmsg(1, "A name cannot contain / or \\"); return 1; }
    if (!strcmp(name, ".") || !strcmp(name, "..")) { fmsg(1, "Invalid name"); return 1; }
    return 0;
}

// r: 名前変更
static void rename_selected(const char *arg) {
    FilerPane *p = AP;
    FilerEntry *e = pane_sel(p);
    if (!e || entry_is_parent(e) || is_drive_list(p)) { fmsg(1, "Cannot rename this item"); return; }
    char old[512], name[512];
    safe_copy(old, sizeof(old), e->name);
    if (arg && arg[0]) safe_copy(name, sizeof(name), arg);
    else if (!filer_input("Rename: ", name, sizeof(name), old)) return;
    if (!name[0] || strcmp(name, old) == 0 || bad_name(name)) return;
    char src[1600], dst[1600];
    path_join(p->is_remote, p->path, old, src, sizeof(src));
    path_join(p->is_remote, p->path, name, dst, sizeof(dst));
    // ローカルで大文字小文字だけの変更は同じファイルとして見えるので許す
    if (fs_stat(p->is_remote, dst, NULL) && (p->is_remote || _stricmp(old, name) != 0)) {
        fmsg(1, "Already exists: %s", name); return;
    }
    if (fs_rename(p->is_remote, src, dst) != 0) { fmsg(1, "Rename failed: %s", old); return; }
    pane_reload(p);
    pane_select_name(p, name);
    fmsg(0, "Renamed: %s -> %s", old, name);
}

// :mkdir / :touch
static void create_entry(const char *arg, int dir) {
    FilerPane *p = AP;
    if (is_drive_list(p)) { fmsg(1, "Open a folder first"); return; }
    char name[512];
    if (arg && arg[0]) safe_copy(name, sizeof(name), arg);
    else if (!filer_input(dir ? "New folder: " : "New file: ", name, sizeof(name), NULL)) return;
    if (!name[0] || bad_name(name)) return;
    char path[1600];
    path_join(p->is_remote, p->path, name, path, sizeof(path));
    if (fs_stat(p->is_remote, path, NULL)) { fmsg(1, "Already exists: %s", name); return; }
    int rc = dir ? fs_mkdir(p->is_remote, path) : fs_touch(p->is_remote, path);
    if (rc != 0) { fmsg(1, "Failed to create: %s", name); return; }
    pane_reload(p);
    pane_select_name(p, name);
    fmsg(0, "Created %s: %s", dir ? "folder" : "file", name);
}

// y: 選択中（マークがあればマーク全部）のフルパスを Windows のクリップボードへ（1 行に 1 つ）
static void yank_paths(void) {
    FilerPane *p = AP;
    static FilerEntry *tg[FILER_MAX];
    int n = is_drive_list(p) ? 0 : pane_targets(p, tg);
    if (!n) { fmsg(1, "Nothing selected"); return; }
    size_t cap = (size_t)n * 1700 + 1, len = 0;
    char *txt = malloc(cap);
    if (!txt) return;
    txt[0] = '\0';
    char path[1600];
    for (int i = 0; i < n; i++) {
        path_join(p->is_remote, p->path, tg[i]->name, path, sizeof(path));
        len += snprintf(txt + len, cap - len, "%s%s", path, i < n - 1 ? "\r\n" : "");
    }
    int wn = MultiByteToWideChar(CP_UTF8, 0, txt, -1, NULL, 0);
    int ok = 0;
    if (wn > 0 && OpenClipboard(NULL)) {
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, (size_t)wn * sizeof(wchar_t));
        if (h) {
            MultiByteToWideChar(CP_UTF8, 0, txt, -1, (wchar_t *)GlobalLock(h), wn);
            GlobalUnlock(h);
            EmptyClipboard();
            ok = SetClipboardData(CF_UNICODETEXT, h) != NULL;
            if (!ok) GlobalFree(h);
        }
        CloseClipboard();
    }
    if (!ok) fmsg(1, "Could not open the clipboard");
    else if (n == 1) fmsg(0, "Copied path: %s", txt);
    else fmsg(0, "Copied %d paths", n);
    free(txt);
}

static void set_sort(int s) {
    static const char *names[] = { "name", "size (largest first)", "time (newest first)" };
    g_fsort = s;
    pane_reapply(&g_panes[0]);
    pane_reapply(&g_panes[1]);
    fmsg(0, "Sort by %s", names[s]);
}

static void toggle_hidden(void) {
    g_fshow_hidden = !g_fshow_hidden;
    pane_reapply(&g_panes[0]);
    pane_reapply(&g_panes[1]);
    fmsg(0, g_fshow_hidden ? "Hidden files: shown" : "Hidden files: hidden (NoDot)");
}

// マウス無効中は簡易編集（端末の範囲選択）を戻す
static void filer_mouse_mode(void) {
    if (g_fu.mouse) mouse_input_mode();
    else SetConsoleMode(g_hIn, ENABLE_PROCESSED_INPUT | ENABLE_EXTENDED_FLAGS |
                               ENABLE_WINDOW_INPUT | ENABLE_QUICK_EDIT_MODE);
}

static void toggle_mouse(void) {
    g_fu.mouse = !g_fu.mouse;
    filer_mouse_mode();
    fmsg(0, g_fu.mouse ? "Mouse: on" : "Mouse: off (terminal text selection works)");
}

// :cd PATH（リモートは realpath で正規化、ローカルは GetFullPathName）
static void cmd_cd(const char *arg) {
    FilerPane *p = AP;
    if (!arg[0]) { go_home(); return; }
    char raw[1600], path[1600];
    if (p->is_remote) {
        if (arg[0] == '~') snprintf(raw, sizeof(raw), "%s%s", g_fu.rhome, arg + 1);
        else if (arg[0] == '/') safe_copy(raw, sizeof(raw), arg);
        else path_join(1, p->path, arg, raw, sizeof(raw));
        if (r_realpath(raw, path, sizeof(path)) < 0) safe_copy(path, sizeof(path), raw);
    } else {
        if (arg[0] == '~') snprintf(raw, sizeof(raw), "%s%s", g_fu.lhome, arg + 1);
        else if ((isalpha((unsigned char)arg[0]) && arg[1] == ':') || (arg[0] == '\\' && arg[1] == '\\'))
            safe_copy(raw, sizeof(raw), arg);
        else if (!p->path[0]) { fmsg(1, "Give a full path (e.g. C:\\Users)"); return; }
        else path_join(0, p->path, arg, raw, sizeof(raw));
        for (char *c = raw; *c; c++) if (*c == '/') *c = '\\';
        if (isalpha((unsigned char)raw[0]) && raw[1] == ':' && raw[2] == '\0') strcat(raw, "\\");
        DWORD r = GetFullPathNameA(raw, sizeof(path), path, NULL);
        if (r == 0 || r >= sizeof(path)) safe_copy(path, sizeof(path), raw);
        size_t l = strlen(path);
        if (l > 3 && path[l-1] == '\\') path[l-1] = '\0';
    }
    pane_cd(p, path);
}


// name が "q|quit" のような | 区切りの別名のどれかと一致するか
static int is_cmd(const char *name, const char *aliases) {
    size_t n = strlen(name);
    for (const char *p = aliases; *p; ) {
        size_t len = strcspn(p, "|");
        if (len == n && strncmp(p, name, n) == 0) return 1;
        p += len;
        if (*p == '|') p++;
    }
    return 0;
}

// ":" の後に打ったコマンドを実行する
static void execute_command(char *line) {
    char *cmd = line + strspn(line, " \t");
    size_t len = strlen(cmd);
    while (len > 0 && (cmd[len-1] == ' ' || cmd[len-1] == '\t')) cmd[--len] = '\0';
    if (!cmd[0]) return;
    char *arg = cmd + strcspn(cmd, " \t");
    if (*arg) { *arg++ = '\0'; arg += strspn(arg, " \t"); }

    if      (is_cmd(cmd, "q|quit|q!|quit!|wq|x|exit")) g_fu.quit = 1;
    else if (is_cmd(cmd, "cd"))               cmd_cd(arg);
    else if (is_cmd(cmd, "mkdir|md"))         create_entry(arg, 1);
    else if (is_cmd(cmd, "touch|new"))        create_entry(arg, 0);
    else if (is_cmd(cmd, "rename|mv"))        rename_selected(arg);
    else if (is_cmd(cmd, "delete|rm|del"))    delete_selected();
    else if (is_cmd(cmd, "sort")) {
        if      (is_cmd(arg, "name|n"))       set_sort(0);
        else if (is_cmd(arg, "size|s"))       set_sort(1);
        else if (is_cmd(arg, "time|t|mtime")) set_sort(2);
        else fmsg(1, "Usage: :sort name|size|time");
    }
    else if (is_cmd(cmd, "hidden"))           toggle_hidden();
    else if (is_cmd(cmd, "reload|rl"))        { pane_reload(AP); fmsg(0, "Reloaded"); }
    else if (is_cmd(cmd, "copy|cp"))          clip_set(0);
    else if (is_cmd(cmd, "cut"))              clip_set(1);
    else if (is_cmd(cmd, "paste"))            paste_clip();
    else if (is_cmd(cmd, "yank|y"))           yank_paths();
    else if (is_cmd(cmd, "mouse"))            toggle_mouse();
    else if (is_cmd(cmd, "help|h"))           filer_help();
    else fmsg(1, "Unknown command: %s (:help for the list)", cmd);
}

static void command_mode(void) {
    char line[1024];
    if (filer_input(":", line, sizeof(line), NULL)) execute_command(line);
}

// ---- マウス ---------------------------------------------------
// クリックで選択、ダブルクリックで開く、右クリックで親へ、ホイールで 3 行、ヒントのクリックでそのキー。
// 戻り値は続けて処理するキー（ヒント・ダブルクリック（'l' = 開く））。なければ 0
static int filer_mouse(void) {
    int mx = g_mouse.x, my = g_mouse.y, rows = g_fu.rows;
    if (my == rows) {
        if (g_mouse.button == 1)
            for (int i = 0; i < g_fu.nhints; i++)
                if (mx >= g_fu.hints[i].x0 && mx < g_fu.hints[i].x1) return g_fu.hints[i].key;
        return 0;
    }
    if (my < 1 || my > rows - 2) return 0;   // ステータスライン
    int lw = g_fu.cols / 2;
    int pi = mx <= lw ? 0 : 1;
    int bx = pi ? lw + 1 : 1, bw = pi ? g_fu.cols - lw : lw;
    FilerPane *p = &g_panes[pi];
    if (g_mouse.wheel) { wheel_move(p, -g_mouse.wheel * 3); return 0; }
    if (g_mouse.button == 2) { g_fu.active = pi; go_parent(); return 0; }
    if (g_mouse.button != 1) return 0;
    g_fu.active = pi;
    int row = my - FL_TOP;
    if (row < 0 || row >= g_fu.vis || mx <= bx || mx >= bx + bw - 1) return 0;
    int idx = p->scroll + row;
    if (idx >= p->count) return 0;
    p->selected = idx;
    return g_mouse.dbl ? 'l' : 0;
}

// ---- ファジー検索（/ と f）-----------------------------------
// 打つたびに絞り込み、一致の良い順に並べる。Enter はフォルダなら入って検索を続け、ファイルなら絞り込んだまま NOR へ。
// Ctrl-f は開かずに絞り込んだまま NOR へ。ESC は取り消し（同じフォルダにいれば入る前の絞り込みとカーソルに戻す）
static void search_mode(void) {
    int pi = g_fu.active;
    FilerPane *p = &g_panes[pi];
    char before[256], before_name[512], before_path[1024];   // ESC で戻すための入る前の状態
    safe_copy(before, sizeof(before), p->filter);
    safe_copy(before_path, sizeof(before_path), p->path);
    pane_sel_name(p, before_name, sizeof(before_name));

    g_fu.ins = 1;
    safe_copy(g_fu.query, sizeof(g_fu.query), p->filter);  // 今の絞り込みの続きから打つ
    g_fu.msg[0] = '\0';
    g_key_raw = 1;
    int pending = 0;
    while (1) {
        filer_draw();
        int key = pending ? pending : read_key();
        pending = 0;
        if (key == KEY_MOUSE) {
            int k = filer_mouse();
            if (g_fu.active != pi) break;  // 別のペインをクリック: 絞り込みを残して NOR へ
            safe_copy(g_fu.query, sizeof(g_fu.query), p->filter);  // 右クリックで親へ移ると解除される
            pending = (k == 'l') ? KEY_ENTER : k;
            continue;
        }
        if (key == KEY_ESC) {
            if (strcmp(p->path, before_path) == 0) { pane_set_filter(p, before); pane_select_name(p, before_name); }
            else pane_set_filter(p, "");
            break;
        }
        if (key == CTRL('f')) break;
        if (key == KEY_HOTKEY || key == 0) { g_fu.quit = 1; break; }
        if (key == KEY_ENTER) {
            FilerEntry *c = pane_sel(p);
            if (!c) continue;
            if (!c->is_dir) break;
            open_selected();                                   // 入った先で続けて絞り込める
            g_fu.query[0] = '\0';
            continue;
        }
        switch (key) {
        case KEY_UP: case CTRL('p'):                 move_cursor(p, -1); continue;
        case KEY_DOWN: case CTRL('n'): case KEY_TAB: move_cursor(p, +1); continue;
        case KEY_PGDN: wheel_move(p, +g_fu.vis); continue;
        case KEY_PGUP: wheel_move(p, -g_fu.vis); continue;
        case KEY_RESIZE: wprint(CLEAR); continue;
        default: break;
        }
        size_t cur = strlen(g_fu.query);   // カーソルは常に末尾
        if (line_edit(g_fu.query, sizeof(g_fu.query), &cur, key) == LE_CHANGED)
            pane_set_filter(p, g_fu.query);
    }

    g_key_raw = 0;
    g_fu.ins = 0;
    g_fu.query[0] = '\0';
}

// ===== ファイラーメインループ =================================
void run_filer(LIBSSH2_SESSION *session, Connection *c) {
    g_ses = session;
    detect_dir_color();
    while (!(g_sftp = libssh2_sftp_init(session)) && ssh_again()) ssh_wait();
    if (!g_sftp) { wprint(C_ERR " SFTP init failed\r\n" RESET); Sleep(1500); return; }
    memset(&g_prog, 0, sizeof(g_prog));
    InitializeCriticalSection(&g_prog.cs);

    static int inited = 0, last_active = 0;
    memset(&g_fu, 0, sizeof(g_fu));
    g_fu.mouse = 1; g_fu.active = last_active;
    filer_layout();
    get_user_home(g_fu.lhome, sizeof(g_fu.lhome));
    if (r_realpath(".", g_fu.rhome, sizeof(g_fu.rhome)) < 0)
        snprintf(g_fu.rhome, sizeof(g_fu.rhome), "/home/%s", c->user);

    // 初回: ローカルはダウンロードフォルダ、リモートはシェルのいまのフォルダ（取れなければホーム）。
    // 2 回目以降は前回の場所から（同じ接続の間）
    if (!inited) {
        memset(g_panes, 0, sizeof(g_panes));
        init_local_path(g_panes[0].path, sizeof(g_panes[0].path));
        if (r_shell_cwd(g_panes[1].path, sizeof(g_panes[1].path)) < 0)
            safe_copy(g_panes[1].path, sizeof(g_panes[1].path), g_fu.rhome);
        inited = 1;
    }
    g_panes[0].is_remote = 0;
    g_panes[1].is_remote = 1;
    if (pane_list(&g_panes[0], 1) < 0) {
        safe_copy(g_panes[0].path, sizeof(g_panes[0].path), g_fu.lhome);
        pane_list(&g_panes[0], 0);
    }
    int rok = pane_list(&g_panes[1], 1) >= 0;
    if (!rok && strcmp(g_panes[1].path, g_fu.rhome) != 0) {   // 開けなければホーム、それも駄目なら "/"
        safe_copy(g_panes[1].path, sizeof(g_panes[1].path), g_fu.rhome);
        rok = pane_list(&g_panes[1], 1) >= 0;
    }
    if (!rok) {
        safe_copy(g_panes[1].path, sizeof(g_panes[1].path), "/");
        pane_list(&g_panes[1], 0);
    }

    // vim 等が代替スクリーン未使用 → 代替スクリーンで元画面を保存・復元
    // vim 使用中（代替スクリーンをネストできない）→ 上書きし SIGWINCH で再描画
    int use_alt = !g_in_alt_screen;
    if (use_alt) wprint(ESC "[?1049h");
    wprint(ESC "[?25l" CLEAR);
    filer_mouse_mode();

    int count = 0, pending = 0;  // count: 5j のような回数指定。pending: マウスから発行するキー
    while (!g_fu.quit) {
        filer_draw();
        int key = pending ? pending : read_key();
        pending = 0;
        if (key == KEY_MOUSE) { g_fu.msg[0] = '\0'; pending = filer_mouse(); continue; }
        if (key == KEY_RESIZE) { wprint(CLEAR); continue; }
        if (key == KEY_HOTKEY || key == 'q' || key == 0) break;
        g_fu.msg[0] = '\0';
        if (key >= '0' && key <= '9' && (count > 0 || key != '0')) {
            if (count < 10000) count = count * 10 + (key - '0');
            snprintf(g_fu.pending, sizeof(g_fu.pending), "%d", count);
            continue;
        }
        int n = count > 0 ? count : 1, had_count = count > 0;
        count = 0;
        g_fu.pending[0] = '\0';
        FilerPane *p = AP;
        if (key == KEY_ESC) {  // 回数 → 絞り込み → マーク → 閉じる の順に解いていく
            if (had_count) continue;
            if (p->filter[0]) pane_set_filter(p, "");
            else if (mark_count(p) > 0) clear_marks(p);
            else break;
            continue;
        }
        switch (key) {
        case KEY_UP:   case 'k': move_cursor(p, -n); break;
        case KEY_DOWN: case 'j': move_cursor(p, +n); break;
        case KEY_ENTER: case 'l': case KEY_RIGHT: open_selected(); break;
        case KEY_BS: case 'h': case KEY_LEFT: go_parent(); break;
        case CTRL('d'): wheel_move(p, +g_fu.vis / 2); break;
        case CTRL('u'): wheel_move(p, -g_fu.vis / 2); break;
        case KEY_PGDN: case CTRL('f'): wheel_move(p, +g_fu.vis); break;
        case KEY_PGUP: case CTRL('b'): wheel_move(p, -g_fu.vis); break;
        case KEY_HOME: jump_cursor(p, 0); break;
        case KEY_END:  jump_cursor(p, p->count - 1); break;
        case KEY_TAB:  g_fu.active = 1 - g_fu.active; break;
        case ' ': toggle_mark(p, n); break;
        case '%': mark_all(p); break;
        case 'g': goto_menu(); break;
        case '/': case 'f': search_mode(); break;
        case ':': command_mode(); break;
        case 'c': transfer_to_other(0); break;
        case 'x': transfer_to_other(1); break;
        case 'p': paste_clip(); break;
        case 'r': rename_selected(NULL); break;
        case 'd': case KEY_DEL: delete_selected(); break;
        case 'y': yank_paths(); break;
        case 'n': set_sort(0); break;
        case 's': set_sort(1); break;
        case 't': set_sort(2); break;
        case '.': toggle_hidden(); break;
        case 'm': toggle_mouse(); break;
        case 'R': case CTRL('r'): case KEY_F5: pane_reload(p); fmsg(0, "Reloaded"); break;
        case '?': case KEY_F1: filer_help(); break;
        default: break;
        }
    }
    last_active = g_fu.active;
    FlushConsoleInputBuffer(g_hIn);  // 残ったマウスイベント等をシェルに持ち込まない
    int rc;
    SSH_RETRY_CLEANUP(rc, libssh2_sftp_shutdown(g_sftp));   // EAGAIN のまま放ると SFTP のチャネルが残る
    g_sftp = NULL;
    DeleteCriticalSection(&g_prog.cs);
    wprint(ESC "[?25h");
    if (use_alt) wprint(ESC "[?1049l");  // 通常シェル: 元画面を完全復元（vim 使用中は SIGWINCH で再描画）
}
