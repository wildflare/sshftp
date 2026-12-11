// editor.c - 接続先の編集フォーム
#include "sshftp.h"

// ===== 接続先の編集フォーム ===================================
// 1 画面のフォームで全項目をその場で編集する。Tab / ↑↓ で項目を移り、Ctrl-S か [ Save ] で保存、
// ESC か [ Cancel ] で取り消し（変更があれば確認）。マウスで項目・認証方式・ボタンを選べる。
//
//   1          タイトルバー
//   3..        Name / Host / Port / User、空行、Auth、Password（または Key file / Passphrase）、空行、Keepalive
//   その下      [ Save ]   [ Cancel ]
//   rows-4     区切り線
//   rows-3..-2 選択中の項目の説明（エラーは赤）
//   rows-1     区切り線
//   rows       ヘルプバー（クリック可）

enum { EF_NAME, EF_HOST, EF_PORT, EF_USER, EF_AUTH, EF_PASS, EF_KEY, EF_PHRASE, EF_KA,
       EF_SAVE, EF_CANCEL, EF_COUNT };

#define ED_HELP " Tab/Up/Dn:Field | Enter:Next | Ctrl-S:Save | ESC:Cancel | ^R:Show pass | ^U:Clear"
#define C_INPUT   ESC "[0;37;48;5;237m"   // 入力欄
#define C_INPUT_F ESC "[0;97;48;5;24m"    // 入力欄（選択中）
#define ED_LABEL_X 5
#define ED_BOX_X   19
#define ED_NUM_W   8                      // Port / Keepalive の入力欄の幅

typedef struct {
    Connection c;          // 編集中のコピー（保存したときだけ書き戻す）
    char port[12], ka[12]; // 数値の欄は文字列で編集する
    int  focus;            // EF_*
    size_t cur;            // 入力欄のカーソル位置（バイト）
    int  reveal;           // パスワード・パスフレーズを表示する
    int  dirty;
    char err[200];         // 説明欄に赤で出すエラー
    // 以下は ed_draw が描いた位置（マウスの当たり判定に使う）
    int  row[EF_COUNT];    // 項目の行（0 = 非表示）
    int  box_w;            // 文字列の入力欄の幅
    int  start[EF_COUNT];  // 入力欄の表示開始位置（表示文字列のバイト）
    int  auth_x[2];        // Auth 行の "( ) Password" / "( ) Public key" の桁
    int  save_x, cancel_x, btn_row;
    int  cur_x, cur_y;     // 端末のカーソルを置く位置（cur_y = 0 なら出さない）
} EdState;

static char *ed_buf(EdState *s, int f, size_t *size) {
    switch (f) {
    case EF_NAME:   *size = sizeof(s->c.name);       return s->c.name;
    case EF_HOST:   *size = sizeof(s->c.host);       return s->c.host;
    case EF_PORT:   *size = sizeof(s->port);         return s->port;
    case EF_USER:   *size = sizeof(s->c.user);       return s->c.user;
    case EF_PASS:   *size = sizeof(s->c.pass);       return s->c.pass;
    case EF_KEY:    *size = sizeof(s->c.keyfile);    return s->c.keyfile;
    case EF_PHRASE: *size = sizeof(s->c.passphrase); return s->c.passphrase;
    case EF_KA:     *size = sizeof(s->ka);           return s->ka;
    default:        *size = 0;                       return NULL;
    }
}
static int ed_secret(int f)  { return f == EF_PASS || f == EF_PHRASE; }
static int ed_numeric(int f) { return f == EF_PORT || f == EF_KA; }
static int ed_box_w(EdState *s, int f) { return ed_numeric(f) ? ED_NUM_W : s->box_w; }
static int ed_visible(EdState *s, int f) {
    if (f == EF_PASS) return s->c.auth_type == AUTH_PASSWORD;
    if (f == EF_KEY || f == EF_PHRASE) return s->c.auth_type == AUTH_PUBKEY;
    return 1;
}
static void ed_focus(EdState *s, int f) {
    s->focus = f;
    size_t sz; char *b = ed_buf(s, f, &sz);
    s->cur = b ? strlen(b) : 0;   // 入った項目はカーソルを末尾に
}
static void ed_move(EdState *s, int d) {
    int f = s->focus;
    do { f = (f + d + EF_COUNT) % EF_COUNT; } while (!ed_visible(s, f));
    ed_focus(s, f);
}
static void ed_set_auth(EdState *s, int auth) {
    if ((int)s->c.auth_type != auth) { s->c.auth_type = auth; s->dirty = 1; }
}
// 項目 f に移ってエラーを出す（ed_validate 用。常に 0）
static int ed_fail(EdState *s, int f, const char *msg) {
    ed_focus(s, f);
    safe_copy(s->err, sizeof(s->err), msg);
    return 0;
}

static const char *ed_hint(EdState *s) {
    switch (s->focus) {
    case EF_NAME:   return "Name shown in the list. Leave it empty to use the host.";
    case EF_HOST:   return "Host name or IP address of the SSH server.";
    case EF_PORT:   return "SSH port (1-65535, usually 22).";
    case EF_USER:   return "Login user name.";
    case EF_AUTH:   return "Space / Left / Right (or P / K) to switch: password, or a private key file.";
    case EF_PASS:   return "Stored as plain text in connections.json. Empty = try none / empty password, then ask at login.";
    case EF_KEY:    return "Path to the private key file, e.g. C:/Users/you/.ssh/id_ed25519";
    case EF_PHRASE: return "Passphrase of the key (empty if none). Stored as plain text in connections.json.";
    case EF_KA:     return "Seconds between keepalive packets. 0 = off.";
    case EF_SAVE:   return "Save and go back to the list (Ctrl-S).";
    default:        return "Discard the changes and go back to the list (ESC).";
    }
}

// 入力欄の表示用文字列（伏せ字なら文字数ぶんの '*'）と、その中でのカーソル位置
static void ed_disp(EdState *s, int f, char *out, size_t outsz, size_t *dcur) {
    size_t sz; const char *b = ed_buf(s, f, &sz);
    if (ed_secret(f) && !s->reveal) {
        size_t n = 0, cn = 0;
        for (size_t i = 0; b[i] && n < outsz - 1; ) {
            unsigned cp;
            if (i < s->cur) cn++;
            out[n++] = '*';
            i += utf8_next(b + i, &cp);
        }
        out[n] = '\0';
        *dcur = (f == s->focus) ? cn : n;
    } else {
        safe_copy(out, outsz, b);
        *dcur = (f == s->focus) ? s->cur : strlen(out);
    }
}

// 表示文字列の byte 位置 → 元の文字列の byte 位置（伏せ字は 1 文字 = 1 バイトなので文字数で数える）
static size_t ed_disp_to_buf(EdState *s, int f, size_t d) {
    size_t sz; const char *b = ed_buf(s, f, &sz);
    if (!(ed_secret(f) && !s->reveal)) return d;
    size_t i = 0;
    for (size_t k = 0; k < d && b[i]; k++) { unsigned cp; i += utf8_next(b + i, &cp); }
    return i;
}

// 入力欄 1 つ。選択中の欄はカーソルが常に見えるよう横にずらし、カーソルの位置を覚える
static void ed_draw_box(EdState *s, int f, int y) {
    char disp[1600]; size_t dcur;
    ed_disp(s, f, disp, sizeof(disp), &dcur);
    int focused = (f == s->focus);
    int iw = ed_box_w(s, f) - 2;   // 左右 1 桁ずつ余白
    if (iw < 1) iw = 1;
    size_t st = focused ? (size_t)s->start[f] : 0;   // 選択中でない欄は先頭から見せる
    if (st > dcur) st = dcur;
    while (focused && utf8_width_n(disp + st, dcur - st) > iw - 1) {  // カーソルが右端より先 → 開始を進める
        unsigned cp; st += utf8_next(disp + st, &cp);
    }
    s->start[f] = (int)st;
    move_xy(y, ED_BOX_X);
    wprint(focused ? C_INPUT_F : C_INPUT);
    wprint(" ");
    wprint_w(disp + st, iw);
    wprint(" " RESET);
    if (focused) { s->cur_x = ED_BOX_X + 1 + utf8_width_n(disp + st, dcur - st); s->cur_y = y; }
}

static void ed_blank(int y) { move_xy(y, 1); wprint(ESC "[K"); }

// 行を消してラベル（選択中は "> " 付きのシアン）を出す
static void ed_label(EdState *s, int f, int y, const char *label) {
    s->row[f] = y;
    ed_blank(y);
    move_xy(y, 3);
    if (f == s->focus) wprint(C_TITLE "> ");
    move_xy(y, ED_LABEL_X);
    wprint(label);
    wprint(RESET);
}

// ラベル + 入力欄の 1 行
static void ed_field(EdState *s, int f, int y, const char *label) {
    ed_label(s, f, y, label);
    ed_draw_box(s, f, y);
}

static void ed_draw(EdState *s, int is_new) {
    int cols, rows; get_console_size(&cols, &rows);
    int bw = cols - ED_BOX_X - 26;   // 右に補足を出す余地を残す
    if (bw > 52) bw = 52;
    if (bw < 12) bw = cols - ED_BOX_X - 1;
    if (bw < 4) bw = 4;
    s->box_w = bw;
    memset(s->row, 0, sizeof(s->row));
    s->cur_x = s->cur_y = 0;

    out_begin();
    wprint(ESC "[?25l");
    char title[200];
    if (is_new) safe_copy(title, sizeof(title), " sshftp  -  New Connection");
    else snprintf(title, sizeof(title), " sshftp  -  Edit Connection%s%.100s",
                  s->c.name[0] ? ": " : "", s->c.name);
    draw_title_bar(cols, title, s->dirty ? "modified " : "");
    ed_blank(2);

    int y = 3;
    ed_field(s, EF_NAME, y++, "Name");
    ed_field(s, EF_HOST, y++, "Host / IP");
    ed_field(s, EF_PORT, y++, "Port");
    wprint(C_DIM "  1-65535" RESET);
    ed_field(s, EF_USER, y++, "User");
    ed_blank(y++);

    // 認証方式（ラジオボタン）
    int pw = s->c.auth_type == AUTH_PASSWORD;
    const char *on = s->focus == EF_AUTH ? C_SEL : C_OK;
    ed_label(s, EF_AUTH, y, "Auth");
    s->auth_x[0] = ED_BOX_X;
    s->auth_x[1] = ED_BOX_X + 17;
    move_xy(y, s->auth_x[0]); wprint(pw ? on : "");  wprint(pw ? "(*) Password" : "( ) Password");    wprint(RESET);
    move_xy(y, s->auth_x[1]); wprint(!pw ? on : ""); wprint(!pw ? "(*) Public key" : "( ) Public key"); wprint(RESET);
    y++;

    if (pw) {
        ed_field(s, EF_PASS, y++, "Password");
        if (!s->c.pass[0]) wprint(C_DIM "  empty = ask at login" RESET);
        ed_blank(y++);   // 公開鍵（2 行）のときと高さを揃える
    } else {
        ed_field(s, EF_KEY, y++, "Key file");
        if (s->c.keyfile[0])
            wprint(GetFileAttributesA(s->c.keyfile) == INVALID_FILE_ATTRIBUTES
                   ? C_ERR "  not found" RESET : C_OK "  found" RESET);
        ed_field(s, EF_PHRASE, y++, "Passphrase");
    }
    ed_blank(y++);

    ed_field(s, EF_KA, y++, "Keepalive");
    wprint(C_DIM "  sec  (0 = off)" RESET);
    ed_blank(y++);

    // ボタン
    s->btn_row = s->row[EF_SAVE] = s->row[EF_CANCEL] = y;
    s->save_x = ED_BOX_X; s->cancel_x = ED_BOX_X + 12;
    ed_blank(y);
    move_xy(y, s->save_x);
    wprint(s->focus == EF_SAVE ? C_SEL "[ Save ]" RESET : C_OK "[ Save ]" RESET);
    move_xy(y, s->cancel_x);
    wprint(s->focus == EF_CANCEL ? C_SEL "[ Cancel ]" RESET : "[ Cancel ]");
    y++;

    // 空き行を消す → 説明欄 → ヘルプバー
    int hint_top = rows - 4;
    if (hint_top <= y) hint_top = y + 1;
    for (int r = y; r < hint_top; r++) ed_blank(r);
    draw_rule(hint_top, cols);
    ed_blank(hint_top + 1);
    move_xy(hint_top + 1, 3);
    if (s->err[0]) { wprint(C_ERR); wprint_w(s->err, cols - 4); }
    else           { wprint_w(ed_hint(s), cols - 4); }
    wprint(RESET);
    ed_blank(hint_top + 2);
    draw_rule(rows - 1, cols);
    move_xy(rows, 1);
    wprint(C_HELP); wprint_w(ED_HELP, cols - 1); wprint(RESET ESC "[K");

    if (s->cur_y) { move_xy(s->cur_y, s->cur_x); wprint(ESC "[?25h"); }
    out_end();
}

// 入力内容を確かめる。問題があればその項目に移ってエラーを出し 0
static int ed_validate(EdState *s) {
    static const int text[] = { EF_NAME, EF_HOST, EF_USER, EF_PASS, EF_KEY, EF_PHRASE };
    for (size_t i = 0; i < sizeof(text) / sizeof(text[0]); i++) {
        size_t sz; const char *b = ed_buf(s, text[i], &sz);
        if (ed_visible(s, text[i]) && strchr(b, '"'))   // connections.json が壊れるため
            return ed_fail(s, text[i], "A value cannot contain \" (double quote).");
    }
    if (!s->c.host[0]) return ed_fail(s, EF_HOST, "Host is required.");
    if (!s->c.user[0]) return ed_fail(s, EF_USER, "User is required.");
    int port = atoi(s->port);
    if (port < 1 || port > 65535) return ed_fail(s, EF_PORT, "Port must be 1-65535.");
    if (s->c.auth_type == AUTH_PUBKEY && !s->c.keyfile[0])
        return ed_fail(s, EF_KEY, "Key file is required for public key auth.");
    return 1;
}

// 左クリック (mx, my)。項目・認証方式・ボタン・ヘルプバーの項目を選ぶ。押したことになるキーを返す（なければ 0）
static int ed_click(EdState *s, int mx, int my, int rows) {
    static const HelpKey help_map[] = {
        {"Ctrl-S", CTRL('s')}, {"ESC", KEY_ESC}, {"^R", CTRL('r')}, {"^U", CTRL('u')}, {"Enter", KEY_ENTER},
    };
    if (my == rows) return help_key_at(ED_HELP, help_map, (int)(sizeof(help_map) / sizeof(help_map[0])), mx);
    if (my == s->btn_row) {
        if (mx >= s->save_x   && mx < s->save_x + 8)    { ed_focus(s, EF_SAVE);   return KEY_ENTER; }
        if (mx >= s->cancel_x && mx < s->cancel_x + 10) { ed_focus(s, EF_CANCEL); return KEY_ENTER; }
        return 0;
    }
    for (int f = 0; f < EF_SAVE; f++) {
        if (s->row[f] != my) continue;
        ed_focus(s, f);
        if (f == EF_AUTH) {
            if (mx >= s->auth_x[0] && mx < s->auth_x[0] + 12) ed_set_auth(s, AUTH_PASSWORD);
            if (mx >= s->auth_x[1] && mx < s->auth_x[1] + 14) ed_set_auth(s, AUTH_PUBKEY);
        } else if (mx > ED_BOX_X && mx < ED_BOX_X + ed_box_w(s, f)) {
            // クリックした位置にカーソル（表示文字列を桁で数え、元の文字列の位置に直す）
            char disp[1600]; size_t dcur;
            ed_disp(s, f, disp, sizeof(disp), &dcur);
            size_t i = (size_t)s->start[f];
            int col = ED_BOX_X + 1;
            while (disp[i]) {
                unsigned cp; int nb = utf8_next(disp + i, &cp);
                int cw = utf8_display_width(cp);
                if (col + cw > mx) break;
                col += cw; i += nb;
            }
            s->cur = ed_disp_to_buf(s, f, i);
        }
        break;
    }
    return 0;
}

// フォームで c を編集する。保存したら 1（c を書き換える）、取り消したら 0（c はそのまま）
int edit_connection(Connection *c, int is_new) {
    static EdState s;
    memset(&s, 0, sizeof(s));
    s.c = *c;
    snprintf(s.port, sizeof(s.port), "%d", c->port);
    snprintf(s.ka, sizeof(s.ka), "%d", c->keepalive > 0 ? c->keepalive : 0);
    ed_focus(&s, is_new ? EF_HOST : EF_NAME);
    g_key_raw = 1;   // 全角も文字として入力する
    wprint(CLEAR);
    int result = 0, pending = 0;
    while (1) {
        mouse_input_mode();   // 確認ダイアログなどの後でもマウスとリサイズ通知を受ける
        ed_draw(&s, is_new);
        int key = pending ? pending : read_key();
        pending = 0;
        if (key == KEY_MOUSE) {
            int rows; get_console_size(NULL, &rows);
            if (g_mouse.button == 1) pending = ed_click(&s, g_mouse.x, g_mouse.y, rows);
            continue;
        }
        if (key == KEY_RESIZE) { wprint(CLEAR); continue; }
        s.err[0] = '\0';

        // 保存・取り消し
        if (key == CTRL('s') || (key == KEY_ENTER && s.focus == EF_SAVE)) {
            if (ed_validate(&s)) { result = 1; break; }
            continue;
        }
        if (key == KEY_ENTER && s.focus == EF_CANCEL) key = KEY_ESC;
        if (key == KEY_ESC || key == 0) {
            if (s.dirty) {
                int cols, rows; get_console_size(&cols, &rows);
                const char *lines[] = { "Discard the changes to this connection?" };
                int yes = confirm_dialog(cols, rows, C_YEL, "Discard?", lines, 1);
                wprint(CLEAR);
                if (!yes) continue;
            }
            break;
        }

        // 項目の移動
        if (key == CTRL('r')) { s.reveal = !s.reveal; continue; }
        if (key == KEY_TAB || key == KEY_DOWN || key == KEY_ENTER) { ed_move(&s, +1); continue; }
        if (key == KEY_UP) { ed_move(&s, -1); continue; }

        if (s.focus == EF_AUTH) {
            if (key == ' ' || key == KEY_LEFT || key == KEY_RIGHT)
                ed_set_auth(&s, s.c.auth_type == AUTH_PASSWORD ? AUTH_PUBKEY : AUTH_PASSWORD);
            else if (key == 'p' || key == 'P') ed_set_auth(&s, AUTH_PASSWORD);
            else if (key == 'k' || key == 'K') ed_set_auth(&s, AUTH_PUBKEY);
            continue;
        }
        if (s.focus == EF_SAVE || s.focus == EF_CANCEL) {
            if (key == KEY_LEFT || key == KEY_RIGHT) ed_focus(&s, s.focus == EF_SAVE ? EF_CANCEL : EF_SAVE);
            continue;
        }

        // 入力欄の編集（Port / Keepalive は数字だけ）
        if (ed_numeric(s.focus) && (key == KEY_WCHAR || (key >= 32 && key < 127 && !isdigit(key)))) {
            safe_copy(s.err, sizeof(s.err), "Digits only.");
            continue;
        }
        size_t sz; char *b = ed_buf(&s, s.focus, &sz);
        int r = line_edit(b, sz, &s.cur, key);
        if (r == LE_CHANGED) s.dirty = 1;
        else if (r == LE_FULL) safe_copy(s.err, sizeof(s.err), "Too long.");
    }
    g_key_raw = 0;
    wprint(ESC "[?25l");
    if (!result) return 0;

    // 保存: 数値を戻し、使わない認証方式の値は消す
    s.c.port = atoi(s.port);
    s.c.keepalive = atoi(s.ka);
    if (!s.c.name[0]) safe_copy(s.c.name, sizeof(s.c.name), s.c.host);
    if (s.c.auth_type == AUTH_PASSWORD) s.c.keyfile[0] = s.c.passphrase[0] = '\0';
    else s.c.pass[0] = '\0';
    *c = s.c;
    return 1;
}
