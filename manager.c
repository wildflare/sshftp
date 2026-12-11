// manager.c - 接続先の保存・読み込み（connections.json）と接続先マネージャー
#include "sshftp.h"

static Connection g_conns[MAX_CONNECTIONS];
static int        g_conn_count = 0;
static char       g_config_path[MAX_PATH + 32];

// ===== 設定ファイルパス =======================================
void init_config_path(void) {
    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof(exe));
    char *last = strrchr(exe, '\\');
    if (last) {
        *(last + 1) = '\0';
        snprintf(g_config_path, sizeof(g_config_path), "%sconnections.json", exe);
    } else {
        safe_copy(g_config_path, sizeof(g_config_path), "connections.json");
    }
}

// ===== JSON 簡易パーサー ======================================
static char *jval(const char *json, const char *key, char *out, size_t sz) {
    char search[128];
    snprintf(search, sizeof(search), "\"%s\"", key);
    const char *p = strstr(json, search);
    if (!p) return NULL;
    p += strlen(search);
    while (*p == ' ' || *p == ':') p++;
    size_t i = 0;
    if (*p == '"') {
        p++;
        while (*p && *p != '"' && i < sz-1) out[i++] = *p++;
    } else {
        while (*p && *p != ',' && *p != '}' && i < sz-1) out[i++] = *p++;
    }
    out[i] = '\0';
    return out;
}

// ===== 接続先の保存・読み込み =================================
void load_connections(void) {
    g_conn_count = 0;
    FILE *f = fopen(g_config_path, "r"); if (!f) return;
    fseek(f, 0, SEEK_END); long sz = ftell(f); rewind(f);
    char *buf = sz >= 0 ? malloc((size_t)sz + 1) : NULL;
    if (!buf) { fclose(f); return; }
    buf[fread(buf, 1, (size_t)sz, f)] = '\0';
    fclose(f);
    char *p = buf;
    while (g_conn_count < MAX_CONNECTIONS) {
        p = strchr(p, '{'); if (!p) break;
        char *end = strchr(p + 1, '}'); if (!end) break;
        *end = '\0';           // 1 件ぶん（{ 〜 }）だけを jval に見せる
        const char *blk = p;
        Connection *c = &g_conns[g_conn_count];
        memset(c, 0, sizeof(*c)); c->port = 22; c->keepalive = 60;
        char tmp[16];
        jval(blk, "name",       c->name,       sizeof(c->name));
        jval(blk, "host",       c->host,       sizeof(c->host));
        if (jval(blk, "port",   tmp, sizeof(tmp))) c->port = atoi(tmp);
        jval(blk, "user",       c->user,       sizeof(c->user));
        jval(blk, "pass",       c->pass,       sizeof(c->pass));
        jval(blk, "keyfile",    c->keyfile,    sizeof(c->keyfile));
        jval(blk, "passphrase", c->passphrase, sizeof(c->passphrase));
        if (jval(blk, "auth_type",  tmp, sizeof(tmp))) c->auth_type = atoi(tmp);
        if (jval(blk, "keepalive",  tmp, sizeof(tmp))) c->keepalive = atoi(tmp);
        if (c->host[0] && c->user[0]) g_conn_count++;
        p = end + 1;
    }
    free(buf);
}

static void save_connections(void) {
    FILE *f = fopen(g_config_path, "w"); if (!f) return;
    fprintf(f, "[\n");
    for (int i = 0; i < g_conn_count; i++) {
        Connection *c = &g_conns[i];
        fprintf(f,
            "  {\"name\":\"%s\",\"host\":\"%s\",\"port\":%d,\"user\":\"%s\","
            "\"auth_type\":%d,\"pass\":\"%s\",\"keyfile\":\"%s\","
            "\"passphrase\":\"%s\",\"keepalive\":%d}%s\n",
            c->name, c->host, c->port, c->user, (int)c->auth_type,
            c->pass, c->keyfile, c->passphrase, c->keepalive,
            i < g_conn_count - 1 ? "," : "");
    }
    fprintf(f, "]\n"); fclose(f);
}

// ===== 接続先マネージャー =====================================
// 画面レイアウト（rows 行）:
//   1            タイトルバー
//   2            列見出し
//   3            区切り線
//   4..list_end  一覧（スクロール）
//   [rows-6       区切り線      ]  rows >= MGR_DETAIL_MIN のときだけ
//   [rows-5..rows-2 詳細パネル  ]
//   rows-1       区切り線
//   rows         ヘルプバー（クリック可）
#define MGR_LIST_TOP    4
#define MGR_DETAIL_MIN  16
#define MGR_HELP " Enter:Connect | n:New | e:Edit | c:Clone | d:Del | S-Up/Dn:Order | q:Quit"

static char g_mgr_msg[300];   // ヘルプバーの代わりに 1 回だけ出すメッセージ
static int  g_mgr_msg_err;

typedef struct {
    int cols, rows;
    int nw, hw, uw;    // 名前・ホスト・ユーザー列の表示幅
    int visible;       // 一覧の行数
    int detail;        // 詳細パネルを出すか
} MgrLayout;

static void mgr_layout(MgrLayout *L) {
    get_console_size(&L->cols, &L->rows);
    int n = 4, h = 4, u = 4;
    for (int i = 0; i < g_conn_count; i++) {
        int w;
        if ((w = utf8_str_width(g_conns[i].name)) > n) n = w;
        if ((w = utf8_str_width(g_conns[i].host)) > h) h = w;
        if ((w = utf8_str_width(g_conns[i].user)) > u) u = w;
    }
    if (n > 24) n = 24;
    if (h > 32) h = 32;
    if (u > 16) u = 16;
    // " > " + "NN " + name + 2 + host + 2 + port(5) + 2 + user + 2 + auth(4) + 1
    int need = 3 + 3 + n + 2 + h + 2 + 5 + 2 + u + 2 + 4 + 1;
    while (need > L->cols && h > 8) { h--; need--; }
    while (need > L->cols && n > 8) { n--; need--; }
    while (need > L->cols && u > 6) { u--; need--; }
    L->nw = n; L->hw = h; L->uw = u;
    L->detail = L->rows >= MGR_DETAIL_MIN;
    int list_end = L->detail ? L->rows - 7 : L->rows - 2;
    L->visible = list_end - MGR_LIST_TOP + 1;
    if (L->visible < 1) L->visible = 1;
}

// 行の残りを埋めて色を戻す（選択行は全幅反転にするため空白で埋める）
static void mgr_fill(int used, int cols, int fill) {
    if (fill) put_spaces(cols - used);
    wprint(RESET ESC "[K");
}

static void mgr_draw_row(const MgrLayout *L, int r, int idx, int sel) {
    move_xy(r, 1);
    if (idx < 0 || idx >= g_conn_count) { wprint(ESC "[K"); return; }
    Connection *c = &g_conns[idx];
    int is = (idx == sel);
    const char *auth, *acol;
    if (c->auth_type == AUTH_PUBKEY) { auth = "key"; acol = C_YEL; }
    else if (c->pass[0])             { auth = "pw";  acol = C_OK;  }
    else                             { auth = "ask"; acol = C_DIM; }
    wprint(is ? C_SEL " > " : "   ");
    wprintf2("%2d ", idx + 1);
    wprint_w(c->name, L->nw); wprint("  ");
    wprint_w(c->host, L->hw); wprintf2("  %5d  ", c->port);
    wprint_w(c->user, L->uw); wprint("  ");
    if (!is) wprint(acol);
    wprint_w(auth, 4);
    if (!is) wprint(RESET);
    mgr_fill(3 + 3 + L->nw + 2 + L->hw + 2 + 5 + 2 + L->uw + 2 + 4, L->cols, is);
}

// 詳細パネルの 1 行: "  Label     : value"
static void mgr_detail_line(const MgrLayout *L, int r, const char *label, const char *val) {
    move_xy(r, 1);
    wprintf2(C_DIM "  %-10s: " RESET, label);
    int w = L->cols - 15;
    if (w > 0) wprint_w(val, w);
    wprint(ESC "[K");
}

static void draw_manager(const MgrLayout *L, int sel, int scroll) {
    int cols = L->cols, rows = L->rows;
    wprint(ESC "[?25l");

    char right[64];
    snprintf(right, sizeof(right), "%d connection%s ", g_conn_count, g_conn_count == 1 ? "" : "s");
    draw_title_bar(cols, " sshftp  -  SSH Connection Manager", right);

    // 列見出し
    move_xy(2, 1);
    wprint(C_TITLE "    # ");
    wprint_w("Name", L->nw); wprint("  ");
    wprint_w("Host", L->hw); wprint("   Port  ");
    wprint_w("User", L->uw); wprint("  Auth");
    wprint(RESET ESC "[K");
    draw_rule(3, cols);

    // 一覧
    for (int i = 0; i < L->visible; i++) {
        int r = MGR_LIST_TOP + i;
        if (g_conn_count == 0) {
            move_xy(r, 1);
            if (i == 1) wprint(C_DIM "   No connections yet. Press n (or click n:New below) to add one." RESET);
            wprint(ESC "[K");
            continue;
        }
        mgr_draw_row(L, r, scroll + i, sel);
    }
    // スクロール位置の目印（一覧の右端）
    if (g_conn_count > L->visible) {
        if (scroll > 0) { move_xy(MGR_LIST_TOP, cols); wprint(C_DIM "^" RESET); }
        if (scroll + L->visible < g_conn_count) {
            move_xy(MGR_LIST_TOP + L->visible - 1, cols); wprint(C_DIM "v" RESET);
        }
    }

    // 詳細パネル
    if (L->detail) {
        draw_rule(rows - 6, cols);
        if (g_conn_count > 0 && sel >= 0 && sel < g_conn_count) {
            Connection *c = &g_conns[sel];
            char v[700];
            mgr_detail_line(L, rows - 5, "Name", c->name[0] ? c->name : "(no name)");
            snprintf(v, sizeof(v), "%s@%s:%d", c->user, c->host, c->port);
            mgr_detail_line(L, rows - 4, "Target", v);
            if (c->auth_type == AUTH_PUBKEY)
                snprintf(v, sizeof(v), "Public key  %s%s", c->keyfile,
                         c->passphrase[0] ? "  (passphrase saved)" : "");
            else if (c->pass[0])
                snprintf(v, sizeof(v), "Password (saved)");
            else
                snprintf(v, sizeof(v), "Password (not saved: try none/empty, then ask at login)");
            mgr_detail_line(L, rows - 3, "Auth", v);
            if (c->keepalive > 0) snprintf(v, sizeof(v), "%d sec", c->keepalive);
            else                  snprintf(v, sizeof(v), "off");
            mgr_detail_line(L, rows - 2, "Keepalive", v);
        } else {
            for (int r = rows - 5; r <= rows - 2; r++) { move_xy(r, 1); wprint(ESC "[K"); }
        }
    }

    draw_rule(rows - 1, cols);
    move_xy(rows, 1);
    if (g_mgr_msg[0]) {  // 直前の操作の結果（次のキーで消える）
        wprint(g_mgr_msg_err ? C_ERR " " : C_OK " "); wprint_w(g_mgr_msg, cols - 2);
    } else {
        wprint(C_HELP); wprint_w(MGR_HELP, cols - 1);
    }
    wprint(RESET ESC "[K");
}

// 追加したら 1
static int mgr_add(void) {
    if (g_conn_count >= MAX_CONNECTIONS) {
        safe_copy(g_mgr_msg, sizeof(g_mgr_msg), "Too many connections.");
        g_mgr_msg_err = 1;
        return 0;
    }
    Connection c;
    memset(&c, 0, sizeof(c)); c.port = 22; c.keepalive = 60;
    if (!edit_connection(&c, 1)) return 0;
    g_conns[g_conn_count++] = c;
    save_connections();
    snprintf(g_mgr_msg, sizeof(g_mgr_msg), "Added: %s", c.name);
    g_mgr_msg_err = 0;
    return 1;
}
static void mgr_edit(int idx) {
    if (idx < 0 || idx >= g_conn_count) return;
    if (!edit_connection(&g_conns[idx], 0)) return;
    save_connections();
    snprintf(g_mgr_msg, sizeof(g_mgr_msg), "Saved: %s", g_conns[idx].name);
    g_mgr_msg_err = 0;
}
static void mgr_del(int idx) {
    if (idx < 0 || idx >= g_conn_count) return;
    for (int i = idx; i < g_conn_count - 1; i++) g_conns[i] = g_conns[i+1];
    g_conn_count--; save_connections();
}

// 選択中の接続を複製して直後に挿入（名前に " (copy)" を付ける）
static int mgr_clone(int idx) {
    if (idx < 0 || idx >= g_conn_count || g_conn_count >= MAX_CONNECTIONS) return idx;
    for (int i = g_conn_count; i > idx + 1; i--) g_conns[i] = g_conns[i-1];
    g_conns[idx+1] = g_conns[idx];
    char nm[96];
    snprintf(nm, sizeof(nm), "%s (copy)", g_conns[idx].name);
    safe_copy(g_conns[idx+1].name, sizeof(g_conns[idx+1].name), nm);
    g_conn_count++; save_connections();
    return idx + 1;
}

// i 番目と i + d 番目を入れ替える（Shift+↑↓ の並び替え）。入れ替えたら移った先の添字、できなければ i
static int mgr_swap(int i, int d) {
    int j = i + d;
    if (i < 0 || i >= g_conn_count || j < 0 || j >= g_conn_count) return i;
    Connection tmp = g_conns[i];
    g_conns[i] = g_conns[j];
    g_conns[j] = tmp;
    save_connections();
    return j;
}

// マウス操作。*sel / *scroll を動かし、押したことになるキーを返す（なければ 0）
static int mgr_mouse(const MgrLayout *L, int *sel, int *scroll) {
    static const HelpKey help_map[] = {
        {"Enter", KEY_ENTER}, {"n", 'n'}, {"e", 'e'}, {"c", 'c'}, {"d", 'd'}, {"q", 'q'},
    };
    int my = g_mouse.y;
    if (g_mouse.wheel) {
        // ホイール: 選択行とビューを一緒に動かす（端で回り込まない）。
        // 一覧が画面に収まるときは 1 行ずつ、収まらないときは 3 行ずつ。
        // 選択行が見えるようにする調整は run_manager のループ先頭で行う
        if (g_conn_count <= 0) return 0;
        int step = g_conn_count > L->visible ? 3 : 1;
        int maxs = g_conn_count - L->visible; if (maxs < 0) maxs = 0;
        *sel    -= g_mouse.wheel * step;
        *scroll -= g_mouse.wheel * step;
        if (*sel < 0) *sel = 0;
        if (*sel > g_conn_count - 1) *sel = g_conn_count - 1;
        if (*scroll < 0) *scroll = 0;
        if (*scroll > maxs) *scroll = maxs;
        return 0;
    }
    if (my == L->rows)   // ヘルプバー
        return g_mouse.button == 1
            ? help_key_at(MGR_HELP, help_map, (int)(sizeof(help_map)/sizeof(help_map[0])), g_mouse.x) : 0;
    if (my < MGR_LIST_TOP || my >= MGR_LIST_TOP + L->visible) return 0;
    int idx = *scroll + my - MGR_LIST_TOP;
    if (idx >= g_conn_count)   // 空き行のダブルクリックで新規追加
        return (g_mouse.button == 1 && g_mouse.dbl) ? 'n' : 0;
    *sel = idx;
    if (g_mouse.button == 1 && g_mouse.dbl) return KEY_ENTER;   // ダブルクリックで接続
    if (g_mouse.button == 2) return 'e';                         // 右クリックで編集
    return 0;
}

Connection *run_manager(void) {
    int sel = 0, scroll = 0, pending = 0;
    Connection *result = NULL;
    MgrLayout L;
    wprint(ESC "[?1049h" CLEAR);  // 代替スクリーン（終了時に元の画面へ戻す）
    while (1) {
        mouse_input_mode();   // 編集画面などの後でも設定し直す
        mgr_layout(&L);
        if (sel >= g_conn_count) sel = g_conn_count - 1;
        if (sel < 0) sel = 0;
        if (sel < scroll) scroll = sel;
        if (sel >= scroll + L.visible) scroll = sel - L.visible + 1;
        if (scroll > g_conn_count - L.visible) scroll = g_conn_count - L.visible;
        if (scroll < 0) scroll = 0;
        draw_manager(&L, sel, scroll);

        int key = pending ? pending : read_key();
        pending = 0;
        if (key != KEY_RESIZE) g_mgr_msg[0] = '\0';
        if (key == KEY_MOUSE) { pending = mgr_mouse(&L, &sel, &scroll); continue; }
        switch (key) {
        case KEY_UP: case 'k':
            if (g_conn_count > 0) sel = sel > 0 ? sel - 1 : g_conn_count - 1;
            break;
        case KEY_DOWN: case 'j':
            if (g_conn_count > 0) sel = sel < g_conn_count - 1 ? sel + 1 : 0;
            break;
        case KEY_HOME: sel = 0; break;
        case KEY_END:  sel = g_conn_count - 1; break;
        case KEY_PGUP: sel -= L.visible; break;
        case KEY_PGDN: sel += L.visible; if (sel >= g_conn_count) sel = g_conn_count - 1; break;
        case KEY_SHIFT_UP:   sel = mgr_swap(sel, -1); break;
        case KEY_SHIFT_DOWN: sel = mgr_swap(sel, +1); break;
        case KEY_ENTER:
            if (g_conn_count > 0) { result = &g_conns[sel]; goto done; }
            break;
        case KEY_RESIZE: wprint(CLEAR); break;
        case 'n': case 'N':
            if (mgr_add()) sel = g_conn_count - 1;  // 追加した行を選択
            wprint(CLEAR);
            break;
        case 'e': case 'E':
            if (g_conn_count > 0) { mgr_edit(sel); wprint(CLEAR); }
            break;
        case 'c': case 'C': sel = mgr_clone(sel); break;
        case 'd': case 'D': case KEY_DEL: {
            if (g_conn_count == 0) break;
            Connection *c = &g_conns[sel];
            char l1[160], l2[400];
            snprintf(l1, sizeof(l1), "Delete connection: %s", c->name[0] ? c->name : "(no name)");
            snprintf(l2, sizeof(l2), "  %s@%s:%d", c->user, c->host, c->port);
            const char *lines[] = { l1, l2, "", "This cannot be undone." };
            if (confirm_dialog(L.cols, L.rows, C_ERR, "Delete?", lines, 4)) {
                snprintf(g_mgr_msg, sizeof(g_mgr_msg), "Deleted: %s", c->name[0] ? c->name : c->host);
                g_mgr_msg_err = 0;
                mgr_del(sel);
            }
            wprint(CLEAR);
            break;
        }
        case 'q': case 'Q': case KEY_ESC: case 0: goto done;
        }
    }
done:
    FlushConsoleInputBuffer(g_hIn);  // 残ったマウスイベントを次の画面に持ち込まない
    plain_input_mode();
    wprint(ESC "[?25h" ESC "[?1049l");
    return result;
}
