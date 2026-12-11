// filer_view.c - ファイラーのペインの状態と描画・ヘルプ画面
#include "sshftp.h"

// ===== ファジー検索（fd と同じ方式） ===========================
// 区切りの直後（単語の頭）か。先頭・記号の後・camelCase の大文字
static int fz_word_start(const char *name, int off, int prev_off) {
    if (off == 0) return 1;
    unsigned char p = (unsigned char)name[prev_off], c = (unsigned char)name[off];
    if (p < 0x80 && !isalnum(p)) return 1;
    return p < 0x80 && islower(p) && c < 0x80 && isupper(c);
}

// query の各文字が name に順番どおり現れるか（大小文字無視）を調べてスコアを返す。一致しなければ -1。
// matched（FZ_MAX バイト）を渡すと、一致した文字の先頭バイトに 1 を立てる。
// 連続した一致・単語の頭での一致・前寄りの一致ほど高い（fd の fuzzy_score と同じ採点）
static int fuzzy_score(const char *name, const char *query, unsigned char *matched) {
    if (matched) memset(matched, 0, FZ_MAX);
    if (!query[0]) return 0;
    static unsigned nc[FZ_MAX], qc[FZ_MAX];
    static int noff[FZ_MAX], best_pos[FZ_MAX], pos[FZ_MAX];
    int n = 0, m = 0;
    for (int i = 0; name[i]  && n < FZ_MAX; n++) { noff[n] = i; i += utf8_next_lower(name + i, &nc[n]); }
    for (int i = 0; query[i] && m < FZ_MAX; m++) i += utf8_next_lower(query + i, &qc[m]);
    if (m > n) return -1;
    int best = -1, tries = 0;
    for (int start = 0; start <= n - m && tries < 32; start++) {
        if (nc[start] != qc[0]) continue;
        tries++;
        pos[0] = start;
        int j = 1;
        for (int k = start + 1; k < n && j < m; k++)
            if (nc[k] == qc[j]) pos[j++] = k;
        if (j < m) break;  // ここで当たらなければ後ろから始めても当たらない
        int score = 0;
        for (j = 0; j < m; j++) {
            score += 16;
            if (fz_word_start(name, noff[pos[j]], pos[j] > 0 ? noff[pos[j] - 1] : 0)) score += 10;
            if (j > 0) {
                int gap = pos[j] - pos[j - 1] - 1;
                score += gap == 0 ? 12 : -(gap < 8 ? gap : 8);
            }
        }
        score -= pos[0] < 8 ? pos[0] : 8;  // 前の方で当たったものを優先
        if (score > best) { best = score; memcpy(best_pos, pos, sizeof(int) * (size_t)m); }
    }
    if (best >= 0 && matched)
        for (int j = 0; j < m; j++) matched[noff[best_pos[j]]] = 1;
    return best;
}

// ===== ディレクトリ一覧 =======================================
int entry_is_parent(const FilerEntry *e) { return strcmp(e->name, "..") == 0; }

int g_fsort = 0;                // 0=名前 1=サイズ（大きい順） 2=更新日時（新しい順）
int g_fshow_hidden = 1;  // 隠しファイルを表示するか（'.' で切り替え）
static int g_fcmp_remote = 0;   // entry_cmp 用（qsort にはコンテキストを渡せないので）
static int g_fcmp_filter = 0;   // 絞り込み中（スコア順に並べる）

// ".." は常に先頭。絞り込み中はスコア順（同点は短い名前が先）、それ以外はフォルダが先で並び順に従う
static int entry_cmp(const void *a, const void *b) {
    const FilerEntry *ea = a, *eb = b;
    int pa = entry_is_parent(ea), pb = entry_is_parent(eb);
    if (pa != pb) return pb - pa;
    if (g_fcmp_filter) {
        if (ea->score != eb->score) return eb->score - ea->score;
        size_t la = strlen(ea->name), lb = strlen(eb->name);
        if (la != lb) return la < lb ? -1 : 1;
    }
    if (ea->is_dir != eb->is_dir) return eb->is_dir - ea->is_dir;
    if (g_fsort == 1 && ea->size  != eb->size)  return ea->size  < eb->size  ? 1 : -1;
    if (g_fsort == 2 && ea->mtime != eb->mtime) return ea->mtime < eb->mtime ? 1 : -1;
    return g_fcmp_remote ? strcmp(ea->name, eb->name) : _stricmp(ea->name, eb->name);
}

// all[] から表示用の entries[] を作る（隠し・絞り込み・並び替え）。マークは all 側が持つ
static void pane_apply(FilerPane *p) {
    p->count = 0; p->total = 0;
    for (int i = 0; i < p->nall; i++) {
        FilerEntry *a = &p->all[i];
        int parent = entry_is_parent(a);
        if (!g_fshow_hidden && a->is_hidden && !parent) continue;
        if (!parent) p->total++;
        int score = parent ? 0 : fuzzy_score(a->name, p->filter, NULL);
        if (score < 0) continue;
        FilerEntry *e = &p->entries[p->count++];
        *e = *a;
        e->score = score;
        e->src = i;
    }
    g_fcmp_remote = p->is_remote;
    g_fcmp_filter = p->filter[0] != '\0';
    qsort(p->entries, p->count, sizeof(FilerEntry), entry_cmp);
}

// ===== ファイラー（fd 風） ====================================
// 画面とキー操作は file-dir-manager（fd。Helix のファイルピッカー風）に合わせてある。
// fd は 1 ペイン + プレビューだが、ここはローカルとリモートの 2 ペインを左右に並べる。
//
//   1          枠の上辺（" Local: パス " / " Remote: パス "。アクティブな枠はシアン）
//   2          検索欄 " > 文字列        一致数/全体 "
//   3          区切り線
//   4..rows-3  一覧（FL_TOP から g_fu.vis 行）
//   rows-2     枠の下辺
//   rows-1     ステータスライン（NOR / INS・選択中の属性・マーク数・Copy/Cut・Sort・位置）
//   rows       コマンド行（メッセージ / キーのヒント（クリック可） / 入力欄）
char      g_dir_color[40] = ESC "[1;34m";
FilerUI   g_fu;

FilerPane g_panes[2];

FilerClip g_clip;

void fmsg(int err, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    vsnprintf(g_fu.msg, sizeof(g_fu.msg), fmt, ap);
    va_end(ap);
    g_fu.msg_err = err;
}

void filer_layout(void) {
    get_console_size(&g_fu.cols, &g_fu.rows);
    g_fu.vis = g_fu.rows - 6;
    if (g_fu.vis < 1) g_fu.vis = 1;
}

// ---- ペインの状態 --------------------------------------------
FilerEntry *pane_sel(FilerPane *p) {
    if (p->count <= 0 || p->selected < 0 || p->selected >= p->count) return NULL;
    return &p->entries[p->selected];
}
// 選択中の項目の名前（なければ ""）。一覧を作り直した後に同じ項目を選び直すために覚えておく
void pane_sel_name(FilerPane *p, char *out, size_t sz) {
    FilerEntry *e = pane_sel(p);
    safe_copy(out, sz, e ? e->name : "");
}
int is_drive_list(FilerPane *p) { return !p->is_remote && !p->path[0]; }
// 一覧の先頭が ".." なら 1（件数・位置の表示から除く）
static int pane_parents(FilerPane *p) { return p->count > 0 && entry_is_parent(&p->entries[0]); }

// カーソルとスクロールを範囲内に収め、カーソルを画面内に置く
static void pane_clamp(FilerPane *p) {
    int vis = g_fu.vis;
    if (p->selected >= p->count) p->selected = p->count - 1;
    if (p->selected < 0) p->selected = 0;
    int maxs = p->count - vis; if (maxs < 0) maxs = 0;
    if (p->scroll > maxs) p->scroll = maxs;
    if (p->scroll < 0) p->scroll = 0;
    if (p->selected < p->scroll) p->scroll = p->selected;
    if (p->selected >= p->scroll + vis) p->scroll = p->selected - vis + 1;
}

int pane_select_name(FilerPane *p, const char *name) {
    for (int i = 0; name[0] && i < p->count; i++)
        if (strcmp(p->entries[i].name, name) == 0) { p->selected = i; pane_clamp(p); return 1; }
    return 0;
}

// 読み込んで表示用の一覧を作る。keep_marks なら同じ名前のマークを引き継ぐ
int pane_list(FilerPane *p, int keep_marks) {
    static char mk[FILER_MAX][sizeof(((FilerEntry *)0)->name)];   // 読み直す前にマークしていた名前
    int nmk = 0;
    for (int i = 0; keep_marks && i < p->nall; i++)
        if (p->all[i].marked) safe_copy(mk[nmk++], sizeof(mk[0]), p->all[i].name);
    int rc = p->is_remote ? list_remote(p) : list_local(p);
    for (int i = 0; i < p->nall && nmk; i++)
        for (int k = 0; k < nmk; k++)
            if (strcmp(p->all[i].name, mk[k]) == 0) { p->all[i].marked = 1; break; }
    pane_apply(p);
    pane_clamp(p);
    return rc;
}

// 選択中の名前とスクロール位置を保って読み直す（行が増減しても別のファイルに飛ばない）
void pane_reload(FilerPane *p) {
    char was[512];
    pane_sel_name(p, was, sizeof(was));
    int sc = p->scroll;
    pane_list(p, 1);
    pane_select_name(p, was);
    p->scroll = sc;
    pane_clamp(p);
}

// 並び順・隠しファイルの切り替え後: 読み直さずに一覧だけ作り直す
void pane_reapply(FilerPane *p) {
    char was[512];
    pane_sel_name(p, was, sizeof(was));
    pane_apply(p);
    if (!pane_select_name(p, was)) pane_clamp(p);
}

// ディレクトリ移動。開けなければ元の場所に戻してメッセージを出す
int pane_cd(FilerPane *p, const char *path) {
    char old[1024];
    safe_copy(old, sizeof(old), p->path);
    safe_copy(p->path, sizeof(p->path), path);
    p->filter[0] = '\0';
    p->selected = p->scroll = 0;
    if (pane_list(p, 0) < 0) {
        fmsg(1, "Cannot open: %s", path);
        safe_copy(p->path, sizeof(p->path), old);
        pane_list(p, 0);
        return -1;
    }
    return 0;
}

// 絞り込みを設定する。検索中は一番よく一致した項目（.. の次）に、解除ならそれまでの項目にカーソルを置く
void pane_set_filter(FilerPane *p, const char *text) {
    char was[512];
    pane_sel_name(p, was, sizeof(was));
    safe_copy(p->filter, sizeof(p->filter), text);
    pane_apply(p);
    p->selected = p->scroll = 0;
    if (!text[0]) pane_select_name(p, was);
    else if (p->count > 1 && pane_parents(p)) p->selected = 1;
    pane_clamp(p);
}

// ---- カーソル移動 --------------------------------------------
// delta 行動かす。端では反対側へ回り込む
void move_cursor(FilerPane *p, int delta) {
    if (p->count <= 0) return;
    p->selected = ((p->selected + delta) % p->count + p->count) % p->count;
    pane_clamp(p);
}
// idx に置く（範囲外は端に丸める。回り込まない）
void jump_cursor(FilerPane *p, int idx) { p->selected = idx; pane_clamp(p); }
// ホイール・ページ送り: カーソルとビューを同じ量だけ動かす（端では回り込まない）
void wheel_move(FilerPane *p, int delta) {
    if (p->count <= 0) return;
    p->selected += delta;
    p->scroll += delta;
    pane_clamp(p);
}

// ---- マーク --------------------------------------------------
static void set_mark(FilerPane *p, int idx, int on) {
    FilerEntry *e = &p->entries[idx];
    if (entry_is_parent(e)) return;
    e->marked = on;
    p->all[e->src].marked = on;
}
int mark_count(FilerPane *p) {
    int n = 0;
    for (int i = 0; i < p->nall; i++) if (p->all[i].marked) n++;
    return n;
}
void clear_marks(FilerPane *p) {
    for (int i = 0; i < p->nall; i++)  p->all[i].marked = 0;
    for (int i = 0; i < p->count; i++) p->entries[i].marked = 0;
}
// Space: マークを付け外しして 1 つ下へ（回数ぶん）
void toggle_mark(FilerPane *p, int n) {
    for (int k = 0; k < n && p->count > 0; k++) {
        set_mark(p, p->selected, !p->entries[p->selected].marked);
        if (p->selected >= p->count - 1) break;
        p->selected++;
    }
    pane_clamp(p);
}
// %: 表示中の項目を全部マーク（全部付いていれば全部外す）
void mark_all(FilerPane *p) {
    int any = 0, all_on = 1;
    for (int i = 0; i < p->count; i++) {
        if (entry_is_parent(&p->entries[i])) continue;
        any = 1;
        if (!p->entries[i].marked) all_on = 0;
    }
    if (!any) return;
    for (int i = 0; i < p->count; i++) set_mark(p, i, !all_on);
}
// 操作の対象: マークがあればマーク全部（絞り込みで隠れているものも）、なければ選択中の 1 件（.. は除く）
int pane_targets(FilerPane *p, FilerEntry **out) {
    int n = 0;
    for (int i = 0; i < p->nall; i++)
        if (p->all[i].marked && !entry_is_parent(&p->all[i])) out[n++] = &p->all[i];
    if (n == 0) {
        FilerEntry *e = pane_sel(p);
        if (e && !entry_is_parent(e)) out[n++] = &p->all[e->src];
    }
    return n;
}

// ---- 描画 ----------------------------------------------------
static void pane_disp_path(FilerPane *p, char *out, size_t sz) {
    if (is_drive_list(p)) { safe_copy(out, sz, "My Computer"); return; }
    const char *home = p->is_remote ? g_fu.rhome : g_fu.lhome;
    size_t n = strlen(home);
    char sep = p->is_remote ? '/' : '\\';
    int hit = n > 1 &&
        (p->is_remote ? strncmp(p->path, home, n) : _strnicmp(p->path, home, n)) == 0 &&
        (p->path[n] == sep || p->path[n] == '\0');
    if (hit) snprintf(out, sz, "~%s", p->path + n);
    else     safe_copy(out, sz, p->path);
}

// 長いパスは先頭を "..." に置き換えて末尾（今いるフォルダ）を残す
static void path_fit(const char *path, char *out, size_t sz, int maxw) {
    if (maxw < 4) { safe_copy(out, sz, ""); return; }
    if (utf8_str_width(path) <= maxw) { safe_copy(out, sz, path); return; }
    const char *p = path;
    while (*p && utf8_str_width(p) > maxw - 3) { unsigned cp; p += utf8_next(p, &cp); }
    safe_copy(out, sz, "...");
    safe_copy(out + 3, sz - 3, p);
}

// 名前を maxw 桁に収めて出す（入りきらなければ末尾を "~" にする。suffix の "/" "@" は残す）。
// matched の文字は C_HIT で強調し、その後 base に戻す。戻り値は使った桁数
static int draw_fname(const char *name, const char *suffix, int maxw,
                      const unsigned char *matched, const char *base) {
    int sw = (int)strlen(suffix);
    int fits = utf8_str_width(name) + sw <= maxw;
    int limit = fits ? maxw : maxw - sw - 1;
    int used = 0;
    const char *p = name;
    while (*p) {
        unsigned cp;
        int nb = utf8_next(p, &cp);
        int cw = utf8_display_width(cp);
        if (used + cw > limit) break;
        int off = (int)(p - name);
        int hit = matched && off < FZ_MAX && matched[off];
        if (hit) wprint(C_HIT);
        wprint_n(p, (size_t)nb);
        if (hit) wprint(base);
        used += cw; p += nb;
    }
    if (!fits && maxw - sw >= 1) { wprint("~"); used++; }
    wprint(suffix);
    return used + sw;
}

static void fsize_str(const FilerEntry *e, char *out, size_t sz) {
    if (e->is_dir)         safe_copy(out, sz, "<DIR>");
    else if (e->is_broken) safe_copy(out, sz, "-");
    else                   fmt_size(e->size, out, sz);
}

// 一覧の 1 行（x0 から w 桁）。選択行は行全体を反転し左端に '>'、マークは紫の '*'。
// 幅があれば fd と同じく 権限・日時・サイズ の列を、狭ければサイズだけを出す
static void draw_fentry(FilerPane *p, int act, int idx, int x0, int w, int y) {
    move_xy(y, x0);
    if (idx >= p->count) { put_spaces(w); return; }
    FilerEntry *e = &p->entries[idx];
    int cur = (idx == p->selected);
    int details = w >= 56, size_only = !details && w >= 28;
    int size_col = x0 + w - 8, time_col = size_col - 18, mode_col = time_col - 12;
    int name_end = details ? mode_col : size_only ? size_col : x0 + w;
    int name_max = name_end - (x0 + 2) - 1;
    if (name_max < 1) name_max = 1;

    const char *row = cur ? (act ? C_SEL : ESC "[2;7m") : "";
    const char *color = "", *suffix = "";
    if (e->is_dir)         { color = g_dir_color; suffix = "/"; }
    else if (e->is_broken) { color = C_ERR;  suffix = "@"; }
    else if (e->is_link)   { color = C_LINK; suffix = "@"; }
    else if (e->is_exe)      color = C_EXE;
    if (e->marked) color = C_MARK;   // マークは種類の色より優先
    char base[96];
    snprintf(base, sizeof(base), RESET "%s%s", row, color);

    wprint(RESET); wprint(row);
    wprint(cur ? ">" : " ");
    if (e->marked) { wprint(C_MARK "*" RESET); wprint(row); } else wprint(" ");
    wprint(base);
    static unsigned char matched[FZ_MAX];
    int use = p->filter[0] && !entry_is_parent(e) && fuzzy_score(e->name, p->filter, matched) >= 0;
    int used = draw_fname(e->name, suffix, name_max, use ? matched : NULL, base);
    wprint(RESET); wprint(row);
    put_spaces(name_end - (x0 + 2) - used);
    if (details) wprintf2("%-10.10s  %-16.16s  ", e->mode, e->date);
    if (details || size_only) {
        char sz[16]; fsize_str(e, sz, sizeof(sz));
        wprintf2("%7s ", sz);
    }
    wprint(RESET);
}

// ペイン 1 つ（bx 桁目から幅 bw の枠）
static void draw_fpane(int pi, int bx, int bw) {
    FilerPane *p = &g_panes[pi];
    int act = (pi == g_fu.active);
    int w = bw - 2, x0 = bx + 1, rows = g_fu.rows;
    if (w < 8) return;
    const char *bc = act ? C_TITLE : C_DIM;   // 枠の色

    // 上辺: +- Local: ~\path -------+
    char disp[1100], fit[1100], title[1200];
    const char *label = p->is_remote ? "Remote:" : "Local:";
    pane_disp_path(p, disp, sizeof(disp));
    path_fit(disp, fit, sizeof(fit), w - 4 - (int)strlen(label));
    snprintf(title, sizeof(title), " %s %s ", label, fit);
    int tw = utf8_str_width(title);
    if (tw > w - 1) tw = w - 1;
    move_xy(1, bx);
    wprint(bc); wprint("+-"); wprint(RESET);
    wprint(act ? C_HELP : ""); wprint_w(title, tw); wprint(RESET);
    wprint(bc); put_dashes(w - 1 - tw); wprint("+" RESET);

    // 検索欄: " > 文字列           一致数/全体 "
    int parents = pane_parents(p);
    char cnt[40];
    snprintf(cnt, sizeof(cnt), "%d/%d ", p->count - parents, p->total);
    int cw = (int)strlen(cnt);
    int typing = g_fu.ins && act;
    const char *q = typing ? g_fu.query : p->filter;
    int field = w - 3 - cw - 1;
    if (field < 0) field = 0;
    move_xy(2, bx);
    wprint(bc); wprint("|" RESET);
    wprint(" " C_BOLD ">" RESET " ");
    if (q[0])        { wprint(C_YEL); wprint_w(q, field); wprint(RESET); }
    else if (!typing) { wprint(C_DIM); wprint_w("/ to search", field); wprint(RESET); }
    else put_spaces(field);
    wprint(" " C_DIM); wprint(cnt); wprint(RESET);
    wprint(bc); wprint("|" RESET);

    move_xy(3, bx);
    wprint(bc); wprint("+"); put_dashes(w); wprint("+" RESET);

    for (int i = 0; i < g_fu.vis; i++) {
        int y = FL_TOP + i;
        move_xy(y, bx); wprint(bc); wprint("|" RESET);
        draw_fentry(p, act, p->scroll + i, x0, w, y);
        wprint(bc); wprint("|" RESET);
    }
    // 中身がないことを空白のままにせず言葉で示す
    if (p->count - parents == 0 && g_fu.vis > 1 && !is_drive_list(p)) {
        char m[320];
        if (p->filter[0]) snprintf(m, sizeof(m), "No match for \"%.200s\"", p->filter);
        else safe_copy(m, sizeof(m), "(empty folder)");
        move_xy(FL_TOP + parents, x0 + 2);
        wprint(C_DIM); wprint_w(m, w - 3); wprint(RESET);
    }
    move_xy(rows - 2, bx);
    wprint(bc); wprint("+"); put_dashes(w); wprint("+" RESET);
}

// ステータスライン: 左にモード (NOR / INS) と選択中の項目の属性、右に入力途中のキー・マーク数・Sort・位置
static void draw_fstatus(void) {
    static const char *sorts[] = { "Name", "Size", "Time" };
    FilerPane *p = AP;
    int cols = g_fu.cols;
    move_xy(g_fu.rows - 1, 1);
    wprint(g_fu.ins ? C_INS " INS " : C_NOR " NOR ");
    wprint(RESET C_STBAR);

    char sel[64] = "", pos[32], right[256];
    int nm = mark_count(p);
    if (nm) snprintf(sel, sizeof(sel), "%d marked  ", nm);
    if (g_clip.count)
        snprintf(sel + strlen(sel), sizeof(sel) - strlen(sel), "%s %d  ",
                 g_clip.cut ? "Cut" : "Copy", g_clip.count);
    int parents = pane_parents(p);
    int total = p->count - parents, at = p->selected + 1 - parents;
    if (total <= 0)  snprintf(pos, sizeof(pos), " 0/0 ");
    else if (at <= 0) snprintf(pos, sizeof(pos), " -/%d ", total);
    else              snprintf(pos, sizeof(pos), " %d/%d ", at, total);
    snprintf(right, sizeof(right), "%s%s%s%sSort:%s %s", g_fu.pending,
             g_fu.pending[0] ? "   " : "", sel, g_fshow_hidden ? "" : "NoDot  ",
             sorts[g_fsort], pos);
    int rw = (int)strlen(right);
    int avail = cols - 5 - rw;
    if (avail < 0) { wprint_w(right, cols - 5); wprint(RESET); return; }
    char info[96] = "";
    FilerEntry *e = pane_sel(p);
    if (e && !entry_is_parent(e) && !is_drive_list(p)) {
        char sz[16]; fsize_str(e, sz, sizeof(sz));
        snprintf(info, sizeof(info), " %s  %s  %s", e->mode, e->date, sz);
        if (utf8_str_width(info) > avail - 1) snprintf(info, sizeof(info), " %s  %s", e->mode, sz);
    }
    wprint_w(info, avail);
    wprint(right);
    wprint(RESET);
}

static int add_hint(int *col, int maxcol, const char *s, int key, const char *color) {
    int w = (int)strlen(s);
    if (*col + w > maxcol) return 0;
    move_xy(g_fu.rows, *col);
    wprint(color); wprint(s); wprint(RESET);
    if (g_fu.nhints < (int)(sizeof(g_fu.hints) / sizeof(g_fu.hints[0]))) {
        HintHit *h = &g_fu.hints[g_fu.nhints++];
        h->x0 = *col; h->x1 = *col + w; h->key = key;
    }
    *col += w + 2;
    return 1;
}

// コマンド行: 直前の操作の結果（失敗は赤）、なければ幅に収まるだけのキーのヒント（クリックで実行）
static void draw_fcmdline(void) {
    int y = g_fu.rows, maxcol = g_fu.cols - 1;
    move_xy(y, 1); wprint(ESC "[2K");
    g_fu.nhints = 0;
    if (g_fu.msg[0]) {
        move_xy(y, 2);
        wprint(g_fu.msg_err ? C_ERR : "");
        wprint_w(g_fu.msg, g_fu.cols - 3);
        wprint(RESET);
        return;
    }
    static const struct { const char *s; int key; } nor[] = {
        {"/:Search", '/'}, {"Space:Mark", ' '}, {"c:Copy", 'c'}, {"x:Move", 'x'},
        {"d:Del", 'd'}, {"r:Rename", 'r'}, {"Tab:Pane", KEY_TAB}, {"g:Goto", 'g'},
        {"::Cmd", ':'}, {"?:Help", '?'}, {"q:Close", 'q'},
    }, ins[] = {
        {"Enter:Open", KEY_ENTER}, {"ESC:Cancel", KEY_ESC}, {"C-f:KeepFilter", CTRL('f')},
        {"Tab/Up/Dn:Move", 0}, {"C-u:Clear", CTRL('u')},
    };
    int col = 2;
    if (g_fu.ins) {
        for (size_t i = 0; i < sizeof(ins) / sizeof(ins[0]); i++)
            if (!add_hint(&col, maxcol, ins[i].s, ins[i].key, C_DIM)) break;
        return;
    }
    FilerPane *p = AP;
    if (p->filter[0] || mark_count(p) > 0)  // 絞り込み・マーク中は解除方法を真っ先に出す
        add_hint(&col, maxcol, p->filter[0] ? "ESC:ClearFilter" : "ESC:ClearMarks", KEY_ESC, C_BOLD);
    for (size_t i = 0; i < sizeof(nor) / sizeof(nor[0]); i++)
        if (!add_hint(&col, maxcol, nor[i].s, nor[i].key, C_DIM)) break;
}

// 全画面を描く（左右のペイン・ステータスライン・コマンド行）
void filer_draw(void) {
    filer_layout();
    pane_clamp(&g_panes[0]);
    pane_clamp(&g_panes[1]);
    int lw = g_fu.cols / 2;
    out_begin();
    wprint(ESC "[?25l");
    draw_fpane(0, 1, lw);
    draw_fpane(1, lw + 1, g_fu.cols - lw);
    draw_fstatus();
    draw_fcmdline();
    if (g_fu.ins) {  // 検索モードでは検索欄の末尾にカーソルを置く
        int bx = g_fu.active ? lw + 1 : 1, bw = g_fu.active ? g_fu.cols - lw : lw;
        int cx = bx + 4 + utf8_str_width(g_fu.query);
        if (cx > bx + bw - 2) cx = bx + bw - 2;
        move_xy(2, cx);
        wprint(ESC "[?25h");
    }
    out_end();
}

// ---- ヘルプ ---------------------------------------------------
void filer_help(void) {
    static const char *lines[] = {
        "",
        "  Move (NOR mode)",
        "    j / k / Down / Up      Down / up (wraps at the ends; add a count like 5j)",
        "    l / Enter / Right      Enter the folder",
        "    h / Backspace / Left   Parent folder (the cursor lands on the folder you came from)",
        "    Ctrl-d / Ctrl-u        Half a page down / up",
        "    Ctrl-f / Ctrl-b        A page down / up (PgDn / PgUp too)",
        "    Home / End             First / last",
        "    Tab                    Switch pane (Local <-> Remote)",
        "",
        "  Marks",
        "    Space                  Toggle the mark and move down (3 Space marks three). Marked = purple *",
        "    %                      Mark everything shown (only matches while filtered); again to unmark",
        "    ESC                    Clear the filter, then the marks, then close",
        "    c / x / d / y work on all marked items (or on the selected one when nothing is marked)",
        "",
        "  g (Goto menu)",
        "    gg / ge                First / last",
        "    gt / gc / gb           Top / center / bottom of the screen",
        "    gh / g/                Home (~) / root (local root = drive list)",
        "",
        "  Files",
        "    c / x                  Copy / move to the other pane's folder: Local <-> Remote transfers too.",
        "                           Acts on the marked items (or the selected one).",
        "                           Always asks first; if names clash: Overwrite / Skip existing / Cancel.",
        "                           A copy into the same folder gets a _copy name.",
        "    :copy / :cut, then p   Remember items and paste into this pane's folder (Copy N / Cut N)",
        "    d / Delete             Delete (asks first; folders are deleted recursively)",
        "    r                      Rename",
        "    y                      Copy the full path(s) to the Windows clipboard",
        "",
        "  View",
        "    n / s / t              Sort by name / size (largest first) / time (newest first)",
        "    .                      Show / hide hidden files (NoDot in the status line)",
        "    R / F5 / Ctrl-R        Reload (the cursor stays on the same file)",
        "    m                      Mouse on / off (off: the terminal's text selection works)",
        "    ? / F1                 This help",
        "    q / filer key (F12)    Close the filer and go back to the shell",
        "",
        "  Fuzzy search (/ or f; the mode shows INS)",
        "    type                   Filter as you type, best match first (mc finds main.c)",
        "    Down / Up / Tab        Move (Ctrl-n / Ctrl-p too)",
        "    Backspace / C-w / C-u  Delete a character / a word / everything",
        "    Enter                  Folder: enter it and keep searching. File: keep the filter, back to NOR",
        "    Ctrl-f                 Keep the filter and go back to NOR (then d, r, c ...)",
        "    ESC                    Cancel the search",
        "",
        "  Commands (:)",
        "    :q   :cd PATH   :mkdir NAME   :touch NAME   :rename NAME   :delete",
        "    :sort name|size|time   :hidden   :reload   :copy   :cut   :paste   :yank   :mouse   :help",
        "",
        "  Mouse",
        "    click: select   double-click: open   right-click: parent folder   wheel: move by 3",
        "    Click a key hint on the bottom line to run it.",
    };
    int n = (int)(sizeof(lines) / sizeof(lines[0])), top = 0;
    while (1) {
        filer_layout();
        int rows = g_fu.rows, cols = g_fu.cols, h = rows - 4;
        if (h < 1) h = 1;
        if (top > n - h) top = n - h;
        if (top < 0) top = 0;
        out_begin();
        wprint(ESC "[?25l");
        move_xy(1, 1); wprint(C_HELP " sshftp filer - Help" RESET ESC "[K");
        draw_rule(2, cols);
        for (int i = 0; i < h; i++) {
            move_xy(3 + i, 1);
            if (top + i < n) wprint_w(lines[top + i], cols - 1);
            wprint(ESC "[K");
        }
        draw_rule(rows - 1, cols);
        move_xy(rows, 1); wprint(ESC "[2K");
        move_xy(rows, 2);
        wprint(C_DIM); wprint_w("j/k:Scroll  Space/PgDn/PgUp:Page  q/ESC:Close", cols - 3); wprint(RESET);
        out_end();
        int key = read_key();
        switch (key) {
        case 'j': case KEY_DOWN: top++; break;
        case 'k': case KEY_UP:   top--; break;
        case ' ': case KEY_PGDN: case CTRL('f'): top += h; break;
        case KEY_PGUP: case CTRL('b'):           top -= h; break;
        case KEY_HOME: case 'g': top = 0; break;
        case KEY_END:  case 'G': top = n; break;
        case KEY_RESIZE: wprint(CLEAR); break;
        case KEY_MOUSE:
            if (g_mouse.wheel) top -= g_mouse.wheel * 3;
            else if (g_mouse.button == 2) return;
            break;
        case KEY_HOTKEY: case 0: g_fu.quit = 1; return;
        case 'q': case KEY_ESC: case '?': case KEY_F1:
            return;
        default: break;
        }
    }
}
