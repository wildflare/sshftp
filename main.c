// main.c - SSH クライアント with SFTP ファイラー
// Build: gcc -Wall -O2 -o sshftp.exe main.c
//        -Wl,-Bstatic -lssh2 -lssl -lcrypto -lz
//        -Wl,-Bdynamic -lws2_32 -lgdi32 -lcrypt32 -lbcrypt -static-libgcc

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <time.h>
#include <ctype.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <libssh2.h>
#include <libssh2_sftp.h>
#include <windows.h>

// ===== 定数 ===================================================
#define MAX_CONNECTIONS 64
#define FILER_MAX       2048
#define SFTP_DIR_MODE \
    (LIBSSH2_SFTP_S_IRWXU | LIBSSH2_SFTP_S_IRGRP | LIBSSH2_SFTP_S_IXGRP | \
     LIBSSH2_SFTP_S_IROTH | LIBSSH2_SFTP_S_IXOTH)

// libssh2 の呼び出し call を、EAGAIN（非ブロッキングでまだ終わっていない）の間 10ms おきに繰り返し、結果を rc に入れる
#define SSH_RETRY(rc, call) while (((rc) = (call)) == LIBSSH2_ERROR_EAGAIN) Sleep(10)
// 後片付け（close・free・disconnect）用の SSH_RETRY。相手が応えないときに終了処理で固まらないよう 3 秒で諦める
#define SSH_RETRY_CLEANUP(rc, call) \
    for (int retry_ = 0; ((rc) = (call)) == LIBSSH2_ERROR_EAGAIN && retry_ < 300; retry_++) Sleep(10)

// ===== 型定義 =================================================
typedef enum { AUTH_PASSWORD = 0, AUTH_PUBKEY = 1 } AuthType;

typedef struct {
    char     name[64];
    char     host[256];
    int      port;
    char     user[64];
    AuthType auth_type;
    char     pass[64];
    char     keyfile[512];
    char     passphrase[64];
    int      keepalive;  // keepalive 間隔（秒）、0=無効
} Connection;

typedef struct {
    char     name[512];
    int      is_dir;
    int      is_link;    // シンボリックリンク / リパースポイント（名前の後ろに '@'）
    int      is_broken;  // リンク切れ
    int      is_exe;     // 実行ファイル（緑）
    int      is_hidden;  // '.' 始まり（ローカルは隠し属性も）
    int      marked;     // Space / % でマーク
    int      score;      // 絞り込み中のファジー一致スコア（それ以外は 0）
    int      src;        // entries[] → all[] の添字（マークを書き戻すため）
    uint64_t size;
    int64_t  mtime;      // UNIX 時刻（0 = 不明）
    char     date[20];   // "YYYY-MM-DD HH:MM"
    char     mode[12];   // リモート "drwxr-xr-x" / ローカル属性 "d-rhsa"
} FilerEntry;

typedef struct {
    int        is_remote;
    char       path[1024];
    FilerEntry all[FILER_MAX];      // 読み込んだ全件（絞り込み・隠し・並び替えの前）
    int        nall;
    FilerEntry entries[FILER_MAX];  // 表示する一覧（pane_apply が all から作る）
    int        count;
    int        total;               // 絞り込み前の件数（.. を除く。検索欄の 一致数/全体）
    int        selected;
    int        scroll;
    char       filter[256];         // ファジー検索の絞り込み文字列
} FilerPane;

// ===== グローバル =============================================
static Connection g_conns[MAX_CONNECTIONS];
static int        g_conn_count = 0;

static HANDLE g_hIn  = INVALID_HANDLE_VALUE;
static HANDLE g_hOut = INVALID_HANDLE_VALUE;
static DWORD  g_orig_in_mode  = 0;
static DWORD  g_orig_out_mode = 0;

static volatile int g_running       = 0;
static volatile int g_filer_active  = 0;
static volatile int g_in_alt_screen     = 0;
static volatile int g_cursor_needs_reset = 0;
static volatile int g_autowrap_off       = 0;  // ESC[?7l で折り返し無効中

static HANDLE g_filer_event = NULL;
static HANDLE g_filer_done  = NULL;
static HANDLE g_recv_paused = NULL;
static CRITICAL_SECTION g_ssh_cs;

static char g_filer_seq[8] = "\x1b[24~";  // F12 デフォルト（send_thread 用 VT シーケンス）
static int  g_filer_seq_len = 5;
static WORD g_filer_vk  = VK_F12;  // read_key 用 VK コード
static int  g_filer_ctrl_char = 0; // Ctrl+key の場合の制御文字（1-26）

static char g_config_path[MAX_PATH + 32];

// ===== 文字列ユーティリティ ===================================
static void safe_copy(char *dst, size_t dstsz, const char *src) {
    size_t n = strlen(src);
    if (n >= dstsz) {
        n = dstsz - 1;
        // UTF-8 の多バイト文字の途中で切らない（継続バイトを後退）
        while (n > 0 && ((unsigned char)src[n] & 0xC0) == 0x80) n--;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}
// ===== UTF-8 ==================================================
// 1 文字読み、コードポイントを *cp に入れてバイト数を返す。不正なバイト（途中で切れた文字を含む）は
// そのバイト値で 1 バイト。s が "" なら *cp = 0 で 1
static int utf8_next(const char *s, unsigned *cp) {
    const unsigned char *p = (const unsigned char *)s;
    unsigned c; int n;
    if      (*p < 0x80)               { *cp = *p; return 1; }
    else if (*p >= 0xC0 && *p < 0xE0) { c = *p & 0x1F; n = 2; }
    else if (*p >= 0xE0 && *p < 0xF0) { c = *p & 0x0F; n = 3; }
    else if (*p >= 0xF0 && *p < 0xF8) { c = *p & 0x07; n = 4; }
    else { *cp = *p; return 1; }
    for (int i = 1; i < n; i++) {
        if ((p[i] & 0xC0) != 0x80) { *cp = *p; return 1; }
        c = (c << 6) | (p[i] & 0x3F);
    }
    *cp = c;
    return n;
}
// utf8_next と同じだが英字（半角・全角）は小文字にする（ファジー検索の大小文字無視用）
static int utf8_next_lower(const char *s, unsigned *cp) {
    int n = utf8_next(s, cp);
    if ((*cp >= 'A' && *cp <= 'Z') || (*cp >= 0xFF21 && *cp <= 0xFF3A)) *cp += 32;
    return n;
}
// コードポイントを UTF-8 で out に書き、バイト数を返す
static int utf8_put(unsigned cp, char *out) {
    if (cp < 0x80)    { out[0] = (char)cp; return 1; }
    if (cp < 0x800)   { out[0] = (char)(0xC0 | (cp >> 6)); out[1] = (char)(0x80 | (cp & 0x3F)); return 2; }
    if (cp < 0x10000) { out[0] = (char)(0xE0 | (cp >> 12)); out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
                        out[2] = (char)(0x80 | (cp & 0x3F)); return 3; }
    out[0] = (char)(0xF0 | (cp >> 18)); out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F)); out[3] = (char)(0x80 | (cp & 0x3F)); return 4;
}
// i バイト目の 1 文字前の位置
static size_t utf8_prev(const char *s, size_t i) {
    while (i > 0) { i--; if (((unsigned char)s[i] & 0xC0) != 0x80) break; }
    return i;
}
// i バイト目より前の 1 語（空白区切り）の先頭の位置（Ctrl-w 用）
static size_t utf8_del_word(const char *s, size_t i) {
    while (i > 0 && s[i-1] == ' ') i--;
    while (i > 0 && s[i-1] != ' ') i = utf8_prev(s, i);
    return i;
}

// UTF-16 → UTF-8 変換。*hi は前回読み取り末尾で分断された上位サロゲート（無ければ 0）。
// 不正な（対にならない）サロゲートは U+FFFD にする。戻り値は出力バイト数（out は n * 3 + 4 バイト以上）
static int utf16_to_utf8(const wchar_t *w, int n, char *out, wchar_t *hi) {
    int o = 0;
    for (int i = 0; i < n; i++) {
        unsigned cp = w[i];
        if (*hi) {
            unsigned h = *hi;
            *hi = 0;
            if (cp >= 0xDC00 && cp <= 0xDFFF) {
                o += utf8_put(0x10000 + ((h - 0xD800) << 10) + (cp - 0xDC00), out + o);
                continue;
            }
            o += utf8_put(0xFFFD, out + o);
        }
        if (cp >= 0xD800 && cp <= 0xDBFF) { *hi = (wchar_t)cp; continue; }
        if (cp >= 0xDC00 && cp <= 0xDFFF) cp = 0xFFFD;
        o += utf8_put(cp, out + o);
    }
    return o;
}


// ===== 設定ファイルパス =======================================
static void init_config_path(void) {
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

// ===== ホットキー設定 =========================================
static void parse_hotkey(const char *str) {
    if (!str || !*str) return;
    if (strncmp(str, "ctrl-", 5) == 0 && str[5]) {
        char ch = (char)tolower((unsigned char)str[5]);
        if (ch >= 'a' && ch <= 'z') {
            g_filer_seq[0] = ch-'a'+1; g_filer_seq_len = 1;
            g_filer_ctrl_char = ch-'a'+1; g_filer_vk = 0;
        }
        return;
    }
    g_filer_ctrl_char = 0;
    static const struct { const char *name; const char *seq; int len; WORD vk; } fkeys[] = {
        {"f1","\x1bOP",3,VK_F1}, {"f2","\x1bOQ",3,VK_F2},
        {"f3","\x1bOR",3,VK_F3}, {"f4","\x1bOS",3,VK_F4},
        {"f5","\x1b[15~",5,VK_F5},  {"f6","\x1b[17~",5,VK_F6},
        {"f7","\x1b[18~",5,VK_F7},  {"f8","\x1b[19~",5,VK_F8},
        {"f9","\x1b[20~",5,VK_F9},  {"f10","\x1b[21~",5,VK_F10},
        {"f11","\x1b[23~",5,VK_F11},{"f12","\x1b[24~",5,VK_F12},
    };
    for (int i=0; i<(int)(sizeof(fkeys)/sizeof(fkeys[0])); i++)
        if (strcmp(str,fkeys[i].name)==0) {
            memcpy(g_filer_seq,fkeys[i].seq,fkeys[i].len);
            g_filer_seq_len = fkeys[i].len;
            g_filer_vk = fkeys[i].vk;
            return;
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
static void load_connections(void) {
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

// ===== TUI 出力ヘルパー =======================================
#define ESC     "\x1b"
#define CLEAR   ESC "[2J" ESC "[H"
#define RESET   ESC "[0m"
#define C_TITLE ESC "[1;36m"
#define C_SEL   ESC "[1;7m"
#define C_DIM   ESC "[2m"
#define C_HELP  ESC "[1;37m"  // キーガイド用（明るい白）
#define C_ERR   ESC "[1;31m"
#define C_OK    ESC "[1;32m"
#define C_YEL   ESC "[1;33m"
#define C_BAR   ESC "[1;37;44m"   // タイトルバー（青地に白）

static char g_dir_color[40] = ESC "[1;34m";  // フォルダ色（LS_COLORS で上書き）

// 画面全体を描き直すときは out_begin() 〜 out_end() の間の出力をまとめて 1 回で書く
// （WriteConsole の呼び出し回数を減らしてちらつきと遅さを抑える）。
// バッファするのは out_begin() したスレッドの出力だけ（進捗スピナーのスレッドは素通し）
static char  g_obuf[1 << 17];
static int   g_olen = 0;
static DWORD g_otid = 0;
static void out_flush(void) {
    if (g_olen > 0) { DWORD w; WriteConsoleA(g_hOut, g_obuf, (DWORD)g_olen, &w, NULL); g_olen = 0; }
}
static void out_begin(void) { g_otid = GetCurrentThreadId(); }
static void out_end(void)   { out_flush(); g_otid = 0; }

static void wprint_n(const char *s, size_t n) {
    if (g_otid && g_otid == GetCurrentThreadId() && n <= sizeof(g_obuf)) {
        // 文字列は丸ごと入れる（UTF-8 の途中で WriteConsole を分けない）
        if (g_olen + n > sizeof(g_obuf)) out_flush();
        memcpy(g_obuf + g_olen, s, n); g_olen += (int)n;
        return;
    }
    DWORD w; WriteConsoleA(g_hOut, s, (DWORD)n, &w, NULL);
}
static void wprint(const char *s) { wprint_n(s, strlen(s)); }
static void wprintf2(const char *fmt, ...) {
    char buf[2048]; va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    wprint(buf);
}
static void move_xy(int r, int c) { wprintf2(ESC "[%d;%dH", r, c); }

// ch を n 個出す（n <= 0 なら何もしない）
static void put_repeat(char ch, int n) {
    char b[256];
    memset(b, ch, sizeof(b));
    while (n > 0) {
        int k = n < (int)sizeof(b) ? n : (int)sizeof(b);
        wprint_n(b, (size_t)k);
        n -= k;
    }
}
static void put_spaces(int n) { put_repeat(' ', n); }
static void put_dashes(int n) { put_repeat('-', n); }

static void get_console_size(int *cols, int *rows) {
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    int c = 80, r = 24;
    if (GetConsoleScreenBufferInfo(g_hOut, &csbi)) {
        c = csbi.srWindow.Right  - csbi.srWindow.Left + 1;
        r = csbi.srWindow.Bottom - csbi.srWindow.Top  + 1;
    }
    if (cols) *cols = c;
    if (rows) *rows = r;
}

// ===== コンソールモード管理 ===================================
static void tui_restore(void) {
    if (g_hIn  != INVALID_HANDLE_VALUE) SetConsoleMode(g_hIn,  g_orig_in_mode);
    if (g_hOut != INVALID_HANDLE_VALUE) SetConsoleMode(g_hOut, g_orig_out_mode);
}
// キー入力だけ受ける（マウスなし・簡易編集なし）
static void plain_input_mode(void) {
    SetConsoleMode(g_hIn, ENABLE_PROCESSED_INPUT | ENABLE_EXTENDED_FLAGS);
}
// マウスとリサイズ通知も受ける（マネージャー・編集画面・ファイラー）。
// ENABLE_EXTENDED_FLAGS 付きで ENABLE_QUICK_EDIT_MODE を外すので、クリックが範囲選択に取られない
static void mouse_input_mode(void) {
    SetConsoleMode(g_hIn, ENABLE_PROCESSED_INPUT | ENABLE_EXTENDED_FLAGS |
                          ENABLE_WINDOW_INPUT | ENABLE_MOUSE_INPUT);
}

static void tui_init(void) {
    g_hIn  = GetStdHandle(STD_INPUT_HANDLE);
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    GetConsoleMode(g_hIn,  &g_orig_in_mode);
    GetConsoleMode(g_hOut, &g_orig_out_mode);
    SetConsoleMode(g_hOut, ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    plain_input_mode();
    SetConsoleCP(CP_UTF8); SetConsoleOutputCP(CP_UTF8);
    atexit(tui_restore);
}

static DWORD g_raw_in = 0, g_raw_out = 0;
static void console_raw(void) {
    GetConsoleMode(g_hIn,  &g_raw_in);
    GetConsoleMode(g_hOut, &g_raw_out);
    // VTI: キーボード・マウスを VT シーケンスとして ReadFile に流す
    SetConsoleMode(g_hIn,  ENABLE_VIRTUAL_TERMINAL_INPUT);
    SetConsoleMode(g_hOut, ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    // SetConsoleMode が Windows Terminal の VT 状態をリセットして
    // auto-wrap が OFF になることがあるため明示的に ON にする
    wprint(ESC "[?7h");
}
static void console_unraw(void) {
    SetConsoleMode(g_hIn,  g_raw_in);
    SetConsoleMode(g_hOut, g_raw_out);
}

// ===== UTF-8 表示幅対応 =======================================
static int utf8_display_width(unsigned cp) {
    if ((cp >= 0x1100 && cp <= 0x115F) || cp == 0x2329 || cp == 0x232A ||
        (cp >= 0x2E80 && cp <= 0xA4CF) || (cp >= 0xAC00 && cp <= 0xD7FF) ||
        (cp >= 0xF900 && cp <= 0xFAFF) || (cp >= 0xFE10 && cp <= 0xFE6F) ||
        (cp >= 0xFF01 && cp <= 0xFF60) || (cp >= 0xFFE0 && cp <= 0xFFE6))
        return 2;
    return 1;
}

// UTF-8 文字列の先頭 n バイトの表示幅（全角=2）
static int utf8_width_n(const char *s, size_t n) {
    int w = 0;
    for (size_t i = 0; i < n && s[i]; ) {
        unsigned cp;
        i += utf8_next(s + i, &cp);
        w += utf8_display_width(cp);
    }
    return w;
}
static int utf8_str_width(const char *s) { return utf8_width_n(s, (size_t)-1); }

// s をちょうど width 桁で出す（はみ出す文字は出さず、足りない分は空白で埋める）
static void wprint_w(const char *s, int width) {
    char buf[2048];
    int bi = 0, used = 0;
    while (*s) {
        unsigned cp;
        int nb = utf8_next(s, &cp);
        int cw = utf8_display_width(cp);
        if (used + cw > width || bi + nb >= (int)sizeof(buf)) break;
        memcpy(buf + bi, s, nb);
        bi += nb; used += cw; s += nb;
    }
    wprint_n(buf, (size_t)bi);
    put_spaces(width - used);
}

// 1 行目のタイトルバー（青地。左に left、右端に right）
static void draw_title_bar(int cols, const char *left, const char *right) {
    int lw = utf8_str_width(left), rw = utf8_str_width(right);
    move_xy(1, 1);
    wprint(C_BAR);
    if (lw + rw <= cols) { wprint(left); put_spaces(cols - lw - rw); wprint(right); }
    else wprint_w(left, cols);
    wprint(RESET ESC "[K");
}

// 区切り線（薄い色で 1 行ぶん）
static void draw_rule(int row, int cols) {
    move_xy(row, 1);
    wprint(C_DIM); put_dashes(cols); wprint(RESET);
}

// ===== キー入力 ===============================================
#define KEY_UP       1001
#define KEY_DOWN     1002
#define KEY_LEFT     1003
#define KEY_RIGHT    1004
#define CTRL(c)      ((c) & 0x1F)  // Ctrl+英字の制御文字（CTRL('u') = 21）
#define KEY_BS       8             // Backspace（= Ctrl-h）
#define KEY_ENTER    13
#define KEY_ESC      27
#define KEY_TAB      9
#define KEY_DEL      1008  // Delete キー（削除）
#define KEY_RESIZE   1009
#define KEY_SHIFT_UP   1010
#define KEY_SHIFT_DOWN 1011
#define KEY_HOTKEY     1012  // ファイラー起動キー（ファイラー内では終了キー）
#define KEY_MOUSE      1013  // マウスイベント（詳細は g_mouse）
#define KEY_HOME       1014
#define KEY_END        1015
#define KEY_PGUP       1016
#define KEY_PGDN       1017
#define KEY_WCHAR      1018  // 非 ASCII の文字（コードポイントは g_key_wch）
#define KEY_F1         1019
#define KEY_F5         1020

static unsigned g_key_wch;   // read_key が KEY_WCHAR を返したときの文字
static int      g_key_raw;   // 1 なら全角英数を半角に読み替えない（文字列入力中）

// マウスイベント（read_key が KEY_MOUSE を返したときに有効）
// 入力モードに ENABLE_MOUSE_INPUT がある間だけ届く（マネージャー・ファイラー中のみ有効化）
typedef struct {
    int x, y;    // 画面座標（1 始まり、move_xy と同じ）
    int button;  // 1=左, 2=右, 3=中, 0=なし（ホイール）
    int dbl;     // 左ダブルクリック（同じセルを GetDoubleClickTime 内に 2 回）
    int wheel;   // +1=上, -1=下, 0=なし
} MouseEv;
static MouseEv g_mouse;

// MOUSE_EVENT_RECORD → g_mouse。押下（立ち上がり）とホイールだけ通知し 1 を返す
static int decode_mouse(const MOUSE_EVENT_RECORD *me) {
    static DWORD prev = 0, last_tick = 0;
    static int last_x = -1, last_y = -1;
    int top = 0, left = 0;
    CONSOLE_SCREEN_BUFFER_INFO bi;  // バッファ座標 → ウィンドウ座標（旧 conhost のスクロール対策）
    if (GetConsoleScreenBufferInfo(g_hOut, &bi)) { top = bi.srWindow.Top; left = bi.srWindow.Left; }
    memset(&g_mouse, 0, sizeof(g_mouse));
    g_mouse.x = me->dwMousePosition.X - left + 1;
    g_mouse.y = me->dwMousePosition.Y - top  + 1;
    if (me->dwEventFlags & MOUSE_WHEELED) {
        g_mouse.wheel = ((short)HIWORD(me->dwButtonState)) > 0 ? 1 : -1;
        return 1;
    }
    if (me->dwEventFlags & (MOUSE_HWHEELED)) return 0;
    DWORD state   = me->dwButtonState & 0xFFFF;
    DWORD pressed = state & ~prev;
    prev = state;
    if (me->dwEventFlags & MOUSE_MOVED) return 0;  // ドラッグは未対応
    // conhost は 2 回目の押下を DOUBLE_CLICK で送ってくる（立ち上がり判定で拾える）
    if      (pressed & FROM_LEFT_1ST_BUTTON_PRESSED) g_mouse.button = 1;
    else if (pressed & RIGHTMOST_BUTTON_PRESSED)     g_mouse.button = 2;
    else if (pressed & FROM_LEFT_2ND_BUTTON_PRESSED) g_mouse.button = 3;
    else return 0;
    if (g_mouse.button == 1) {
        // ダブルクリックは自前判定（DOUBLE_CLICK フラグを送らない端末もあるため）
        DWORD now = GetTickCount();
        if (last_tick && now - last_tick <= GetDoubleClickTime() &&
            g_mouse.x == last_x && g_mouse.y == last_y) {
            g_mouse.dbl = 1;
            last_tick = 0;  // 3 回目を再びダブルクリック扱いしない
        } else {
            last_tick = now; last_x = g_mouse.x; last_y = g_mouse.y;
        }
    }
    return 1;
}

// 1 キー読む。ReadConsoleInputW で UTF-16 を受け、ASCII はそのまま、
// 全角英数記号（ｊ・ｙ・／ など）と全角スペースは半角に読み替える（IME が ON のままでもキー操作が効く。
// g_key_raw 中は読み替えない）。それ以外の非 ASCII は KEY_WCHAR（文字は g_key_wch）。
static int read_key(void) {
    INPUT_RECORD ir; DWORD n;
    static wchar_t hi = 0;  // サロゲートペアの上位
    while (1) {
        if (!ReadConsoleInputW(g_hIn, &ir, 1, &n) || n == 0) return 0;
        if (ir.EventType == WINDOW_BUFFER_SIZE_EVENT) return KEY_RESIZE;
        if (ir.EventType == MOUSE_EVENT) {
            if (decode_mouse(&ir.Event.MouseEvent)) return KEY_MOUSE;
            continue;
        }
        if (ir.EventType != KEY_EVENT || !ir.Event.KeyEvent.bKeyDown) continue;
        KEY_EVENT_RECORD *ke = &ir.Event.KeyEvent;
        wchar_t wc = ke->uChar.UnicodeChar;
        // ホットキー検出（ファイラー内で同じキーを押すと終了）
        if (g_filer_vk  && ke->wVirtualKeyCode == g_filer_vk)     return KEY_HOTKEY;
        if (g_filer_ctrl_char && wc == (wchar_t)g_filer_ctrl_char) return KEY_HOTKEY;
        switch (ke->wVirtualKeyCode) {
            case VK_F1: return KEY_F1;
            case VK_F5: return KEY_F5;
            default: break;
        }
        switch (ke->wVirtualKeyCode) {
            case VK_UP:
                return (ke->dwControlKeyState & SHIFT_PRESSED) ? KEY_SHIFT_UP : KEY_UP;
            case VK_DOWN:
                return (ke->dwControlKeyState & SHIFT_PRESSED) ? KEY_SHIFT_DOWN : KEY_DOWN;
            case VK_LEFT:   return KEY_LEFT;
            case VK_RIGHT:  return KEY_RIGHT;
            case VK_ESCAPE: return KEY_ESC;
            case VK_RETURN: return KEY_ENTER;
            case VK_TAB:    return KEY_TAB;
            case VK_DELETE: return KEY_DEL;
            case VK_HOME:   return KEY_HOME;
            case VK_END:    return KEY_END;
            case VK_PRIOR:  return KEY_PGUP;
            case VK_NEXT:   return KEY_PGDN;
            default: break;
        }
        if (wc >= 0xD800 && wc <= 0xDBFF) { hi = wc; continue; }
        if (wc >= 0xDC00 && wc <= 0xDFFF) {
            if (!hi) continue;
            g_key_wch = 0x10000 + (((unsigned)hi - 0xD800) << 10) + ((unsigned)wc - 0xDC00);
            hi = 0;
            return KEY_WCHAR;
        }
        hi = 0;
        if (!g_key_raw) {
            if (wc >= 0xFF01 && wc <= 0xFF5E) return wc - 0xFEE0;
            if (wc == 0x3000) return ' ';
        }
        if (wc >= 0x80) { g_key_wch = wc; return KEY_WCHAR; }
        if (wc) return wc;
    }
}

// ヘルプバー（全 ASCII・'|' 区切りの "tok:Label" 項目）の x 桁目（1 始まり）にある
// 項目のキーを返す（無ければ 0）。1 文字 = 1 桁なのでクリック位置をそのまま添字にできる
typedef struct { const char *tok; int key; } HelpKey;
static int help_key_at(const char *s, const HelpKey *map, int nmap, int x) {
    int len = (int)strlen(s), i = x - 1;
    if (i < 0 || i >= len || s[i] == '|') return 0;
    int b = i; while (b > 0 && s[b-1] != '|') b--;   // 項目の先頭
    while (s[b] == ' ') b++;
    const char *colon = strchr(s + b, ':');
    if (!colon) return 0;
    int tl = (int)(colon - (s + b));
    for (int k = 0; k < nmap; k++)
        if ((int)strlen(map[k].tok) == tl && strncmp(map[k].tok, s + b, tl) == 0)
            return map[k].key;
    return 0;
}

// 1 行の入力欄で編集キーを処理する。buf は sz バイト、*cur はカーソルのバイト位置。
// ← → Home End でカーソル移動、Backspace / Delete / Ctrl-w（前の 1 語）/ Ctrl-u（全部）で削除、
// ASCII の印字文字と KEY_WCHAR はカーソル位置に挿入する
enum { LE_NONE,      // 編集キーではない
       LE_MOVED,     // カーソルが動いた（または何も起きなかった）
       LE_CHANGED,   // 中身が変わった
       LE_FULL };    // 入りきらないので入れなかった
static int line_edit(char *buf, size_t sz, size_t *cur, int key) {
    size_t len = strlen(buf), c = *cur < len ? *cur : len, from;
    unsigned cp;
    switch (key) {
    case KEY_LEFT:  *cur = utf8_prev(buf, c); return LE_MOVED;
    case KEY_RIGHT: *cur = c < len ? c + utf8_next(buf + c, &cp) : c; return LE_MOVED;
    case KEY_HOME:  *cur = 0;   return LE_MOVED;
    case KEY_END:   *cur = len; return LE_MOVED;
    // 削除は [from, c) を詰める
    case KEY_BS:    from = utf8_prev(buf, c); break;
    case CTRL('w'): from = utf8_del_word(buf, c); break;
    case CTRL('u'): from = 0; c = len; break;
    case KEY_DEL:   from = c; if (c < len) c += utf8_next(buf + c, &cp); break;
    default: {
        char u[8]; int un = 0;
        if (key == KEY_WCHAR) un = utf8_put(g_key_wch, u);
        else if (key >= 32 && key < 127) { u[0] = (char)key; un = 1; }
        if (!un) return LE_NONE;
        if (len + un >= sz) return LE_FULL;
        memmove(buf + c + un, buf + c, len - c + 1);
        memcpy(buf + c, u, un);
        *cur = c + un;
        return LE_CHANGED;
    }
    }
    *cur = from;
    if (from == c) return LE_MOVED;
    memmove(buf + from, buf + c, len - c + 1);
    return LE_CHANGED;
}

// プロンプトを出してパスワードを 1 行読む（エコーなし。UTF-8 で返す）。
// ReadFile は入力 CP=65001 で非 ASCII を NUL に化かすため ReadConsoleW を使う。
// バッファに収まらない長い行は残りを読み捨てる（次の入力に漏れないように）。
static void read_password(const char *prompt, char *out, size_t outsz) {
    wprint(prompt);
    SetConsoleMode(g_hIn, ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT);
    wchar_t w[512]; DWORD wn = 0;
    if (!ReadConsoleW(g_hIn, w, sizeof(w)/sizeof(w[0]) - 1, &wn, NULL)) wn = 0;
    int has_nl = 0;
    while (wn > 0 && (w[wn-1] == L'\r' || w[wn-1] == L'\n')) { wn--; has_nl = 1; }
    if (!has_nl && wn > 0) {  // 行の残りを捨てる
        wchar_t junk[256]; DWORD jn;
        while (ReadConsoleW(g_hIn, junk, 256, &jn, NULL) && jn > 0 &&
               junk[jn-1] != L'\n') ;
    }
    plain_input_mode();
    wprint("\r\n");
    char tmp[sizeof(w)/sizeof(w[0]) * 3 + 4]; wchar_t hi = 0;
    int n = utf16_to_utf8(w, (int)wn, tmp, &hi);
    if (hi) n += utf8_put(0xFFFD, tmp + n);
    tmp[n] = '\0';
    safe_copy(out, outsz, tmp);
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
static int confirm_dialog(int cols, int rows, const char *color,
                          const char *title, const char **lines, int nlines);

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
static int edit_connection(Connection *c, int is_new) {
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

static Connection *run_manager(void) {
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

// ===== SFTP ファイラー ========================================
#define PATHBUF 1600   // フルパス用のバッファの大きさ

static LIBSSH2_SESSION *g_ses;    // ファイラーが使う接続（run_filer が設定する）
static LIBSSH2_SFTP    *g_sftp;

// 1.2K / 3.4M / 5.6G / 789B
static void fmt_size(uint64_t sz, char *out, size_t n) {
    if      (sz >= (uint64_t)1 << 30) snprintf(out, n, "%.1fG", sz / (double)(1<<30));
    else if (sz >= (uint64_t)1 << 20) snprintf(out, n, "%.1fM", sz / (double)(1<<20));
    else if (sz >= (uint64_t)1 << 10) snprintf(out, n, "%.1fK", sz / (double)(1<<10));
    else                              snprintf(out, n, "%lluB",  (unsigned long long)sz);
}

// %USERPROFILE%（取れなければ C:\）
static void get_user_home(char *out, size_t size) {
    DWORD n = GetEnvironmentVariableA("USERPROFILE", out, (DWORD)size);
    if (n == 0 || n >= size) safe_copy(out, size, "C:\\");
}

// ローカルペインの初期ディレクトリ: カレントディレクトリ。
// 取れないときと Windows ディレクトリ配下（System32 等）のときは %USERPROFILE%
// （ショートカット・管理者 PowerShell から起動すると System32 になるため）
static void init_local_path(char *out, size_t size) {
    char cwd[MAX_PATH] = "", windir[MAX_PATH] = "";
    DWORD n = GetCurrentDirectoryA(sizeof(cwd), cwd);
    UINT w = GetWindowsDirectoryA(windir, sizeof(windir));
    if (n == 0 || n >= sizeof(cwd) || (w > 0 && _strnicmp(cwd, windir, w) == 0))
        get_user_home(out, size);
    else
        safe_copy(out, size, cwd);
}

// ===== ファジー検索（fd と同じ方式） ===========================
#define FZ_MAX 512   // FilerEntry.name の大きさ（一致フラグはバイト単位）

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

// ===== パス ===================================================
// dir にパス区切りで name をつないだものを out に入れる
static void path_join(int remote, const char *dir, const char *name, char *out, size_t sz) {
    size_t l = strlen(dir);
    char sep = remote ? '/' : '\\';
    if (!remote && l == 0) snprintf(out, sz, "%s\\", name);              // ドライブ一覧 → "C:\"
    else if (l && dir[l-1] == sep) snprintf(out, sz, "%s%s", dir, name);
    else snprintf(out, sz, "%s%c%s", dir, sep, name);
}

// path の親フォルダを parent に、path の最後の要素（親から見た名前）を name に入れる。
// 親がなければ 0（リモートの "/"・ローカルのドライブ一覧 ""）。
// ローカルのドライブルート "C:\" の親はドライブ一覧 ""（name は "C:"）
static int path_parent(int remote, const char *path, char *parent, size_t psz, char *name, size_t nsz) {
    char tmp[1024];
    safe_copy(tmp, sizeof(tmp), path);
    if (remote) {
        char *last = strrchr(tmp, '/');
        if (strcmp(tmp, "/") == 0 || !last) return 0;
        safe_copy(name, nsz, last + 1);
        if (last == tmp) last[1] = '\0';   // "/home" → "/"
        else *last = '\0';
        safe_copy(parent, psz, tmp);
        return 1;
    }
    if (!tmp[0]) return 0;
    size_t l = strlen(tmp);
    if (l > 3 && tmp[l-1] == '\\') tmp[--l] = '\0';
    if (l <= 3 && tmp[1] == ':') {          // "C:\" → ドライブ一覧
        snprintf(name, nsz, "%c:", tmp[0]);
        parent[0] = '\0';
        return 1;
    }
    char *last = strrchr(tmp, '\\');
    safe_copy(name, nsz, last ? last + 1 : "");
    if (last) *last = '\0'; else tmp[0] = '\0';
    if (strlen(tmp) == 2 && tmp[1] == ':') strcat(tmp, "\\");   // "C:" → "C:\"
    safe_copy(parent, psz, tmp);
    return 1;
}

// ===== SFTP の呼び出し ========================================
// セッションは非ブロッキングなので、EAGAIN の間は待って呼び直す（SSH_RETRY と同じ考え方）
static int ssh_again(void) { return libssh2_session_last_errno(g_ses) == LIBSSH2_ERROR_EAGAIN; }

static LIBSSH2_SFTP_HANDLE *r_open(const char *path, unsigned long flags, long mode) {
    LIBSSH2_SFTP_HANDLE *h;
    while (!(h = libssh2_sftp_open(g_sftp, path, flags, mode)) && ssh_again()) Sleep(10);
    return h;
}
static LIBSSH2_SFTP_HANDLE *r_opendir(const char *path) {
    LIBSSH2_SFTP_HANDLE *h;
    while (!(h = libssh2_sftp_opendir(g_sftp, path)) && ssh_again()) Sleep(10);
    return h;
}
// ファイル・フォルダのハンドルを閉じる（EAGAIN のまま放ると閉じられずに残る）
static void r_close(LIBSSH2_SFTP_HANDLE *h) {
    int rc; SSH_RETRY(rc, libssh2_sftp_close_handle(h));
}
static int r_stat(const char *path, LIBSSH2_SFTP_ATTRIBUTES *at) {
    int rc; SSH_RETRY(rc, libssh2_sftp_stat(g_sftp, path, at)); return rc;
}
static int r_unlink(const char *path) {
    int rc; SSH_RETRY(rc, libssh2_sftp_unlink(g_sftp, path)); return rc;
}
static int r_mkdir(const char *path) {
    int rc; SSH_RETRY(rc, libssh2_sftp_mkdir(g_sftp, path, SFTP_DIR_MODE)); return rc;
}
static int r_rmdir(const char *path) {
    int rc; SSH_RETRY(rc, libssh2_sftp_rmdir(g_sftp, path)); return rc;
}
static int r_rename(const char *src, const char *dst) {
    int rc; SSH_RETRY(rc, libssh2_sftp_rename(g_sftp, src, dst)); return rc;
}
static int r_realpath(const char *in, char *out, size_t sz) {
    int rc; SSH_RETRY(rc, libssh2_sftp_realpath(g_sftp, in, out, (unsigned)sz - 1));
    if (rc <= 0) return -1;
    out[rc < (int)sz ? rc : (int)sz - 1] = '\0';
    return 0;
}

// ===== フォルダの中身を 1 件ずつ読む（ローカル・リモート共通） ======
// dir_open → while (dir_next) {...} → dir_close。"." と ".." は返さない
typedef struct {
    int    remote;
    char   name[512];
    int    is_dir;                  // フォルダ（ローカルはジャンクション等のリンクも含む。リモートのリンクは含まない）
    // ローカル
    HANDLE fh;
    WIN32_FIND_DATAA fd;            // その項目の情報
    int    unread;                  // fd に FindFirstFile の 1 件目が残っている
    // リモート
    LIBSSH2_SFTP_HANDLE *rh;
    LIBSSH2_SFTP_ATTRIBUTES attrs;  // その項目の属性（リンクは辿らない）
} DirIter;

static int dir_open(DirIter *d, int remote, const char *path) {
    memset(d, 0, sizeof(*d));
    d->remote = remote;
    d->fh = INVALID_HANDLE_VALUE;
    if (remote) return (d->rh = r_opendir(path)) != NULL ? 0 : -1;
    char pat[PATHBUF];
    path_join(0, path, "*", pat, sizeof(pat));
    d->fh = FindFirstFileA(pat, &d->fd);
    if (d->fh == INVALID_HANDLE_VALUE) return -1;
    d->unread = 1;
    return 0;
}

static int dir_next(DirIter *d) {
    while (1) {
        if (d->remote) {
            int rc;
            SSH_RETRY(rc, libssh2_sftp_readdir(d->rh, d->name, sizeof(d->name), &d->attrs));
            if (rc <= 0) return 0;
            d->is_dir = (d->attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) &&
                        LIBSSH2_SFTP_S_ISDIR(d->attrs.permissions);
        } else {
            if (!d->unread && !FindNextFileA(d->fh, &d->fd)) return 0;
            d->unread = 0;
            safe_copy(d->name, sizeof(d->name), d->fd.cFileName);
            d->is_dir = (d->fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        }
        if (strcmp(d->name, ".") != 0 && strcmp(d->name, "..") != 0) return 1;
    }
}

static void dir_close(DirIter *d) {
    if (d->rh) r_close(d->rh);
    if (d->fh != INVALID_HANDLE_VALUE) FindClose(d->fh);
    d->rh = NULL;
    d->fh = INVALID_HANDLE_VALUE;
}

// ===== ディレクトリ一覧 =======================================
static int entry_is_parent(const FilerEntry *e) { return strcmp(e->name, "..") == 0; }

static int g_fsort = 0;         // 0=名前 1=サイズ（大きい順） 2=更新日時（新しい順）
static int g_fshow_hidden = 1;  // 隠しファイルを表示するか（'.' で切り替え）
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

static void fmt_unix_time(int64_t t, char *out, size_t sz) {
    time_t tt = (time_t)t;
    struct tm *tm = t > 0 ? localtime(&tt) : NULL;
    if (tm) strftime(out, sz, "%Y-%m-%d %H:%M", tm);
    else    safe_copy(out, sz, "-");
}

// all[] に 1 件追加して返す（いっぱいなら NULL）
static FilerEntry *list_add(FilerPane *p, const char *name) {
    if (p->nall >= FILER_MAX) return NULL;
    FilerEntry *e = &p->all[p->nall++];
    memset(e, 0, sizeof(*e));
    safe_copy(e->name, sizeof(e->name), name);
    return e;
}
static void list_add_dir(FilerPane *p, const char *name) {
    FilerEntry *e = list_add(p, name);
    if (e) e->is_dir = 1;
}

// ローカルを p->all に読む。パスが "" ならドライブ一覧（My Computer）
static int list_local(FilerPane *p) {
    p->nall = 0;
    if (p->path[0] == '\0') {
        DWORD mask = GetLogicalDrives();
        for (int d = 0; d < 26; d++) {
            char name[4] = { (char)('A' + d), ':', '\0' };
            if (mask & (1u << d)) list_add_dir(p, name);
        }
        return 0;
    }
    list_add_dir(p, "..");   // 必ず追加（ドライブルートでは FindFirstFile が返さないため）
    DirIter d;
    if (dir_open(&d, 0, p->path) < 0) return -1;
    while (dir_next(&d)) {
        FilerEntry *e = list_add(p, d.name); if (!e) break;
        DWORD a = d.fd.dwFileAttributes;
        e->is_dir    = d.is_dir;
        e->is_link   = (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        e->is_hidden = (a & FILE_ATTRIBUTE_HIDDEN) || d.name[0] == '.';
        e->size      = ((uint64_t)d.fd.nFileSizeHigh << 32) | d.fd.nFileSizeLow;
        // FILETIME（1601 年からの 100ns）→ UNIX 時刻
        ULARGE_INTEGER ft;
        ft.LowPart  = d.fd.ftLastWriteTime.dwLowDateTime;
        ft.HighPart = d.fd.ftLastWriteTime.dwHighDateTime;
        e->mtime = ft.QuadPart > 116444736000000000ULL
                 ? (int64_t)((ft.QuadPart - 116444736000000000ULL) / 10000000ULL) : 0;
        fmt_unix_time(e->mtime, e->date, sizeof(e->date));
        if (!e->is_dir) {
            const char *ext = strrchr(e->name, '.');
            e->is_exe = ext && (!_stricmp(ext, ".exe") || !_stricmp(ext, ".bat") ||
                                !_stricmp(ext, ".cmd") || !_stricmp(ext, ".com") ||
                                !_stricmp(ext, ".ps1"));
        }
        snprintf(e->mode, sizeof(e->mode), "%c%c%c%c%c",
                 e->is_link ? 'l' : e->is_dir ? 'd' : '-',
                 (a & FILE_ATTRIBUTE_READONLY) ? 'r' : '-',
                 (a & FILE_ATTRIBUTE_HIDDEN)   ? 'h' : '-',
                 (a & FILE_ATTRIBUTE_SYSTEM)   ? 's' : '-',
                 (a & FILE_ATTRIBUTE_ARCHIVE)  ? 'a' : '-');
    }
    dir_close(&d);
    return 0;
}

static void fmt_sftp_mode(unsigned long perm, int is_link, char *out) {
    const char *rwx = "rwxrwxrwx";
    out[0] = is_link ? 'l' : LIBSSH2_SFTP_S_ISDIR(perm) ? 'd' : '-';
    for (int i = 0; i < 9; i++) out[i + 1] = (perm & (1u << (8 - i))) ? rwx[i] : '-';
    out[10] = '\0';
}

// リモートを p->all に読む。シンボリックリンクはリンク先を stat してフォルダかどうか・属性を取る
static int list_remote(FilerPane *p) {
    p->nall = 0;
    DirIter d;
    if (dir_open(&d, 1, p->path) < 0) return -1;
    if (strcmp(p->path, "/") != 0) list_add_dir(p, "..");   // ルート以外では必ず置く
    while (dir_next(&d)) {
        FilerEntry *e = list_add(p, d.name); if (!e) break;
        LIBSSH2_SFTP_ATTRIBUTES at = d.attrs;
        unsigned long perm = (at.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) ? at.permissions : 0;
        e->is_hidden = d.name[0] == '.';
        e->is_link = LIBSSH2_SFTP_S_ISLNK(perm);
        if (e->is_link) {
            char full[PATHBUF];
            path_join(1, p->path, d.name, full, sizeof(full));
            if (r_stat(full, &at) == 0) perm = (at.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) ? at.permissions : 0;
            else e->is_broken = 1;
        }
        e->is_dir = !e->is_broken && LIBSSH2_SFTP_S_ISDIR(perm);
        e->is_exe = !e->is_dir && (perm & LIBSSH2_SFTP_S_IXUSR);
        if (!e->is_broken) {
            if (at.flags & LIBSSH2_SFTP_ATTR_SIZE)      e->size  = at.filesize;
            if (at.flags & LIBSSH2_SFTP_ATTR_ACMODTIME) e->mtime = (int64_t)at.mtime;
        }
        fmt_unix_time(e->mtime, e->date, sizeof(e->date));
        fmt_sftp_mode(perm, e->is_link, e->mode);
    }
    dir_close(&d);
    return 0;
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

// ===== ファイル転送・コピー・削除 ===============================
// どれも 0 で成功、-1 で失敗。remote / sr / dr はそのパスがリモート側か
static void progress_add_bytes(LONGLONG n);  // 進捗スピナー（後で定義）

static int upload_file(const char *lpath, const char *rpath) {
    FILE *f = fopen(lpath, "rb");
    if (!f) return -1;
    LIBSSH2_SFTP_HANDLE *rh = r_open(rpath, LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC,
                                     LIBSSH2_SFTP_S_IRUSR | LIBSSH2_SFTP_S_IWUSR |
                                     LIBSSH2_SFTP_S_IRGRP | LIBSSH2_SFTP_S_IROTH);
    if (!rh) { fclose(f); return -1; }
    char buf[32768]; size_t nr; int ok = 0;
    while (ok == 0 && (nr = fread(buf, 1, sizeof(buf), f)) > 0) {
        for (size_t sent = 0; sent < nr; ) {
            ssize_t rc;
            SSH_RETRY(rc, libssh2_sftp_write(rh, buf + sent, nr - sent));
            if (rc < 0) { ok = -1; break; }
            sent += (size_t)rc;
            progress_add_bytes((LONGLONG)rc);
        }
    }
    if (ferror(f)) ok = -1;
    r_close(rh);
    fclose(f);
    return ok;
}

// 失敗したら書きかけのローカルファイルは消す
static int download_file(const char *rpath, const char *lpath) {
    LIBSSH2_SFTP_HANDLE *rh = r_open(rpath, LIBSSH2_FXF_READ, 0);
    if (!rh) return -1;
    FILE *f = fopen(lpath, "wb");
    if (!f) { r_close(rh); return -1; }

    char buf[32768]; int ok = 0;
    while (1) {
        ssize_t rc;
        SSH_RETRY(rc, libssh2_sftp_read(rh, buf, sizeof(buf)));
        if (rc == 0) break;
        if (rc < 0 || fwrite(buf, 1, (size_t)rc, f) != (size_t)rc) { ok = -1; break; }
        progress_add_bytes((LONGLONG)rc);
    }
    r_close(rh);
    if (fclose(f) != 0) ok = -1;
    if (ok < 0) DeleteFileA(lpath);
    return ok;
}

static int fs_mkdir(int remote, const char *path) {
    if (remote) return r_mkdir(path) == 0 ? 0 : -1;
    return CreateDirectoryA(path, NULL) ? 0 : -1;
}

// ファイル 1 つのコピー（4 方向）。リモート → リモートは SFTP にコピー命令がないので一時ファイル経由
static int copy_file(int sr, const char *src, int dr, const char *dst) {
    if (!sr && !dr) return CopyFileA(src, dst, FALSE) ? 0 : -1;
    if (!sr) return upload_file(src, dst);
    if (!dr) return download_file(src, dst);
    static unsigned seq = 0;
    char tmpdir[MAX_PATH], tmpf[MAX_PATH + 64];
    GetTempPathA(sizeof(tmpdir), tmpdir);
    snprintf(tmpf, sizeof(tmpf), "%ssshftp_%lu_%u.tmp", tmpdir, GetCurrentProcessId(), seq++);
    int ok = download_file(src, tmpf);
    if (ok == 0) ok = upload_file(tmpf, dst);
    DeleteFileA(tmpf);
    return ok;
}

// フォルダを中身ごとコピー（4 方向）。コピー先のフォルダがすでにあれば（上書き時）その中へ
static int copy_tree(int sr, const char *src, int dr, const char *dst) {
    fs_mkdir(dr, dst);
    DirIter d;
    if (dir_open(&d, sr, src) < 0) return -1;
    int ok = 0;
    while (dir_next(&d)) {
        char sc[PATHBUF], dc[PATHBUF];
        path_join(sr, src, d.name, sc, sizeof(sc));
        path_join(dr, dst, d.name, dc, sizeof(dc));
        ok |= d.is_dir ? copy_tree(sr, sc, dr, dc) : copy_file(sr, sc, dr, dc);
    }
    dir_close(&d);
    return ok;
}

// ローカルのファイルを消す（読み取り専用なら外してから）
static int local_unlink(const char *path) {
    DWORD a = GetFileAttributesA(path);
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_READONLY))
        SetFileAttributesA(path, a & ~FILE_ATTRIBUTE_READONLY);
    return DeleteFileA(path) ? 0 : -1;
}

// フォルダを中身ごと消す。ローカルのジャンクション・シンボリックリンクは辿らずリンク自体だけを消す
// （辿るとリンク先の中身を消してしまう）。リモートのリンクは dir_next がフォルダ扱いしないので unlink される
static int delete_tree(int remote, const char *path) {
    if (!remote) {
        DWORD a = GetFileAttributesA(path);
        if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT))
            return RemoveDirectoryA(path) ? 0 : -1;
    }
    DirIter d;
    if (dir_open(&d, remote, path) == 0) {
        while (dir_next(&d)) {
            char child[PATHBUF];
            path_join(remote, path, d.name, child, sizeof(child));
            if (d.is_dir)    delete_tree(remote, child);
            else if (remote) r_unlink(child);
            else             local_unlink(child);
        }
        dir_close(&d);
    }
    if (remote) return r_rmdir(path) == 0 ? 0 : -1;
    return RemoveDirectoryA(path) ? 0 : -1;
}

// ===== 確認ダイアログ =========================================
// 画面中央に枠付きのモーダルを重ねて、ボタン（fd 風 "[Y]es" "[N]o" など）から 1 つ選ばせ、そのキーを返す。
// keys[i]（小文字。大文字・全角も可）かボタンのクリックで選ぶ。Enter は選択中のボタン（初期は def）、
// ESC・q・右クリック・リサイズは cancel。←→ / Tab / h l でボタンを移る。
// 枠は ASCII（罫線文字は East Asian Ambiguous で幅が端末依存のため）。
// 閉じた後の画面は呼び出し側で描き直すこと。
static int choose_dialog(int cols, int rows, const char *color, const char *title,
                         const char **lines, int nlines,
                         const char *const *labels, const int *keys, int nb, int def, int cancel) {
    int bw_total = 0;
    for (int i = 0; i < nb; i++) bw_total += (int)strlen(labels[i]) + (i ? 3 : 0);
    int inner = 30;
    if (bw_total > inner) inner = bw_total;
    for (int i = 0; i < nlines; i++) {
        int lw = utf8_str_width(lines[i]);
        if (lw > inner) inner = lw;
    }
    if (inner > cols - 8) inner = cols - 8;
    if (inner < 16) inner = 16;
    int bw = inner + 4;                  // "| " + inner + " |"
    int bh = nlines + 5;                 // 上枠・空行・本文・空行・ボタン・下枠
    int top  = (rows - bh) / 2 + 1; if (top  < 1) top  = 1;
    int left = (cols - bw) / 2 + 1; if (left < 1) left = 1;
    int tw = utf8_str_width(title);
    if (tw > inner - 2) tw = inner - 2;
    int sel = 0;
    for (int i = 0; i < nb; i++) if (keys[i] == def) sel = i;
    int padl = (inner - bw_total) / 2; if (padl < 0) padl = 0;

    while (1) {
        int r = top;
        out_begin();
        wprint(ESC "[?25l");
        // 上枠: +- Title ------+
        move_xy(r++, left);
        wprint(color); wprint("+- "); wprint(C_HELP); wprint_w(title, tw);
        wprint(RESET); wprint(color); wprint(" ");
        put_dashes(inner - tw - 1);
        wprint("+" RESET);
        // 空行・本文・空行（i=-1 と i=nlines が空行）
        for (int i = -1; i <= nlines; i++) {
            move_xy(r++, left);
            wprint(color); wprint("|" RESET " ");
            wprint_w((i >= 0 && i < nlines) ? lines[i] : "", inner);
            wprint(" "); wprint(color); wprint("|" RESET);
        }
        // ボタン行
        int by = r;
        move_xy(r++, left);
        wprint(color); wprint("|" RESET " "); put_spaces(padl);
        int used = 0;
        for (int i = 0; i < nb; i++) {
            if (i) { wprint("   "); used += 3; }
            if (i == sel) wprint(C_SEL);
            wprint(labels[i]);
            if (i == sel) wprint(RESET);
            used += (int)strlen(labels[i]);
        }
        put_spaces(inner - padl - used); wprint(" "); wprint(color); wprint("|" RESET);
        // 下枠
        move_xy(r++, left);
        wprint(color); wprint("+");
        put_dashes(inner + 2);
        wprint("+" RESET);
        out_end();

        int key = read_key();
        if (key == KEY_MOUSE) {
            if (g_mouse.button == 2) return cancel;
            if (g_mouse.button == 1 && g_mouse.y == by) {
                int x = left + 2 + padl;
                for (int i = 0; i < nb; i++) {
                    int lw = (int)strlen(labels[i]);
                    if (g_mouse.x >= x && g_mouse.x < x + lw) return keys[i];
                    x += lw + 3;
                }
            }
            continue;
        }
        if (key >= 'A' && key <= 'Z') key += 'a' - 'A';
        for (int i = 0; i < nb; i++) if (key == keys[i]) return keys[i];
        switch (key) {
        case 'q': case KEY_ESC: case KEY_HOTKEY: case KEY_RESIZE: case 0:
            return cancel;
        case KEY_ENTER: return keys[sel];
        case KEY_LEFT: case 'h':  sel = (sel + nb - 1) % nb; break;
        case KEY_RIGHT: case 'l': case KEY_TAB: sel = (sel + 1) % nb; break;
        default: break;
        }
    }
}

// はい／いいえ。Y か [Y]es クリックで 1、N・ESC・q・右クリック・Enter（初期は No）で 0
static int confirm_dialog(int cols, int rows, const char *color,
                          const char *title, const char **lines, int nlines) {
    static const char *const labels[] = { "[Y]es", "[N]o" };
    static const int keys[] = { 'y', 'n' };
    return choose_dialog(cols, rows, color, title, lines, nlines, labels, keys, 2, 'n', 'n') == 'y';
}

// ===== 進捗スピナー ============================================
typedef struct {
    volatile int   active;       // 0=停止, 1=回転中
    volatile int   rows;         // ステータス行
    volatile LONGLONG bytes;     // 転送済みバイト数（atomic 加算用）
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
        LONGLONG b = g_prog.bytes;
        char lbl[256]; safe_copy(lbl, sizeof(lbl), g_prog.label);
        int rows = g_prog.rows;
        LeaveCriticalSection(&g_prog.cs);

        char bstr[32] = "";
        if (b > 0) { bstr[0] = ' '; bstr[1] = ' '; fmt_size((uint64_t)b, bstr + 2, sizeof(bstr) - 2); }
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

static void progress_add_bytes(LONGLONG n) {
    InterlockedExchangeAdd64(&g_prog.bytes, n);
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

// ===== LS_COLORS からフォルダ色を取得 ========================
// チャネルを閉じて解放する。非ブロッキングなので EAGAIN の間は呼び直す（そうしないと解放されずに残る）。
// close は相手の CLOSE を待つ（SSH では CLOSE には必ず CLOSE が返る。応えなければ 3 秒で諦める）
static void channel_close_free(LIBSSH2_CHANNEL *ch) {
    int rc;
    SSH_RETRY_CLEANUP(rc, libssh2_channel_close(ch));
    SSH_RETRY_CLEANUP(rc, libssh2_channel_free(ch));
}

static void detect_dir_color(void) {
    LIBSSH2_CHANNEL *ch;
    while (!(ch = libssh2_channel_open_session(g_ses)) && ssh_again()) Sleep(10);
    if (!ch) return;
    char buf[4096] = {0};
    int rc, total = 0;
    SSH_RETRY(rc, libssh2_channel_exec(ch, "echo $LS_COLORS"));
    while (rc == 0 && total < (int)sizeof(buf) - 1) {
        ssize_t n;
        SSH_RETRY(n, libssh2_channel_read(ch, buf + total, sizeof(buf) - 1 - total));
        if (n <= 0) break;
        total += (int)n;
    }
    channel_close_free(ch);
    const char *p = strstr(buf, "di=");

    if (!p) return;
    p += 3;
    char code[36]; int i = 0;
    while (*p && *p != ':' && *p != '\n' && *p != '\r' && i < 34) code[i++] = *p++;
    code[i] = '\0';
    if (i > 0) snprintf(g_dir_color, sizeof(g_dir_color), ESC "[%sm", code);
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
#define FL_TOP   4
#define C_STBAR  ESC "[0;38;5;252;48;5;236m"  // ステータスライン
#define C_NOR    ESC "[1;38;5;235;48;5;147m"  // モード表示 NOR
#define C_INS    ESC "[1;38;5;235;48;5;114m"  // モード表示 INS
#define C_MARK   ESC "[1;35m"                 // マーク（紫の *）
#define C_HIT    ESC "[1;4;33m"               // ファジー検索で一致した文字
#define C_LINK   ESC "[1;36m"                 // シンボリックリンク
#define C_EXE    ESC "[1;32m"                 // 実行ファイル
#define C_BOLD   ESC "[1m"

typedef struct { int x0, x1, key; } HintHit;   // コマンド行のヒントのクリック範囲

static struct {
    int     active;            // 0=ローカル 1=リモート
    int     cols, rows, vis;   // 画面サイズと一覧の行数
    int     ins;               // 検索モード（INS）中
    int     quit;              // :q
    int     mouse;             // マウス操作が有効か（m で切り替え）
    char    query[256];        // 検索モードで打っている途中の文字列
    char    pending[24];       // 入力途中のキー（回数・g）
    char    msg[600];          // 次のキー入力まで出すメッセージ
    int     msg_err;           // msg を赤で出す
    char    rhome[1024];       // リモートのホーム（realpath "."）
    char    lhome[MAX_PATH];   // %USERPROFILE%
    HintHit hints[24];
    int     nhints;
} g_fu;

static FilerPane g_panes[2];   // ファイラーを閉じても場所を覚えておく（同じ接続の間）
#define AP (&g_panes[g_fu.active])

typedef struct {
    int        count, cut, is_remote;
    char       dir[1024];
    FilerEntry items[FILER_MAX];
} FilerClip;
static FilerClip g_clip;       // c / x で覚えたもの（p で貼り付け。ファイラーを閉じても残る）

static void fmsg(int err, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    vsnprintf(g_fu.msg, sizeof(g_fu.msg), fmt, ap);
    va_end(ap);
    g_fu.msg_err = err;
}

static void filer_layout(void) {
    get_console_size(&g_fu.cols, &g_fu.rows);
    g_fu.vis = g_fu.rows - 6;
    if (g_fu.vis < 1) g_fu.vis = 1;
}

// ---- ペインの状態 --------------------------------------------
static FilerEntry *pane_sel(FilerPane *p) {
    if (p->count <= 0 || p->selected < 0 || p->selected >= p->count) return NULL;
    return &p->entries[p->selected];
}
// 選択中の項目の名前（なければ ""）。一覧を作り直した後に同じ項目を選び直すために覚えておく
static void pane_sel_name(FilerPane *p, char *out, size_t sz) {
    FilerEntry *e = pane_sel(p);
    safe_copy(out, sz, e ? e->name : "");
}
static int is_drive_list(FilerPane *p) { return !p->is_remote && !p->path[0]; }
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

static int pane_select_name(FilerPane *p, const char *name) {
    for (int i = 0; name[0] && i < p->count; i++)
        if (strcmp(p->entries[i].name, name) == 0) { p->selected = i; pane_clamp(p); return 1; }
    return 0;
}

// 読み込んで表示用の一覧を作る。keep_marks なら同じ名前のマークを引き継ぐ
static int pane_list(FilerPane *p, int keep_marks) {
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
static void pane_reload(FilerPane *p) {
    char was[512];
    pane_sel_name(p, was, sizeof(was));
    int sc = p->scroll;
    pane_list(p, 1);
    pane_select_name(p, was);
    p->scroll = sc;
    pane_clamp(p);
}

// 並び順・隠しファイルの切り替え後: 読み直さずに一覧だけ作り直す
static void pane_reapply(FilerPane *p) {
    char was[512];
    pane_sel_name(p, was, sizeof(was));
    pane_apply(p);
    if (!pane_select_name(p, was)) pane_clamp(p);
}

// ディレクトリ移動。開けなければ元の場所に戻してメッセージを出す
static int pane_cd(FilerPane *p, const char *path) {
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
static void pane_set_filter(FilerPane *p, const char *text) {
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
static void move_cursor(FilerPane *p, int delta) {
    if (p->count <= 0) return;
    p->selected = ((p->selected + delta) % p->count + p->count) % p->count;
    pane_clamp(p);
}
// idx に置く（範囲外は端に丸める。回り込まない）
static void jump_cursor(FilerPane *p, int idx) { p->selected = idx; pane_clamp(p); }
// ホイール・ページ送り: カーソルとビューを同じ量だけ動かす（端では回り込まない）
static void wheel_move(FilerPane *p, int delta) {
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
static int mark_count(FilerPane *p) {
    int n = 0;
    for (int i = 0; i < p->nall; i++) if (p->all[i].marked) n++;
    return n;
}
static void clear_marks(FilerPane *p) {
    for (int i = 0; i < p->nall; i++)  p->all[i].marked = 0;
    for (int i = 0; i < p->count; i++) p->entries[i].marked = 0;
}
// Space: マークを付け外しして 1 つ下へ（回数ぶん）
static void toggle_mark(FilerPane *p, int n) {
    for (int k = 0; k < n && p->count > 0; k++) {
        set_mark(p, p->selected, !p->entries[p->selected].marked);
        if (p->selected >= p->count - 1) break;
        p->selected++;
    }
    pane_clamp(p);
}
// %: 表示中の項目を全部マーク（全部付いていれば全部外す）
static void mark_all(FilerPane *p) {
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
static int pane_targets(FilerPane *p, FilerEntry **out) {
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
    snprintf(out, sz, "...%s", p);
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
        {"/:Search", '/'}, {"Space:Mark", ' '}, {"c:Copy", 'c'}, {"x:Cut", 'x'}, {"p:Paste", 'p'},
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
static void filer_draw(void) {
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

// ---- ファイル操作の下請け（ローカル・リモート共通） ----------
// あれば 1（is_dir にフォルダかどうか）
static int fs_stat(int remote, const char *path, int *is_dir) {
    if (!remote) {
        DWORD a = GetFileAttributesA(path);
        if (a == INVALID_FILE_ATTRIBUTES) return 0;
        if (is_dir) *is_dir = (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
        return 1;
    }
    LIBSSH2_SFTP_ATTRIBUTES at;
    if (r_stat(path, &at) != 0) return 0;
    if (is_dir) *is_dir = LIBSSH2_SFTP_S_ISDIR(at.permissions);
    return 1;
}

// 削除（フォルダは中身ごと）。リンク（ジャンクション・シンボリックリンク）はリンク自体だけを消す
static int fs_delete(int remote, const char *path, int is_dir, int is_link) {
    if (is_dir && !is_link) return delete_tree(remote, path);
    if (remote) return r_unlink(path) == 0 ? 0 : -1;
    if (is_dir) return RemoveDirectoryA(path) ? 0 : -1;   // フォルダへのリンク
    return local_unlink(path);
}

// コピー（4 方向: ローカル/リモート → ローカル/リモート）
static int fs_copy(int sr, const char *src, int dr, const char *dst, int is_dir) {
    return is_dir ? copy_tree(sr, src, dr, dst) : copy_file(sr, src, dr, dst);
}

static int fs_rename(int remote, const char *src, const char *dst) {
    if (remote) return r_rename(src, dst) == 0 ? 0 : -1;
    return MoveFileExA(src, dst, MOVEFILE_COPY_ALLOWED) ? 0 : -1;
}

// 空のファイルを作る（あれば失敗）
static int fs_touch(int remote, const char *path) {
    if (remote) {
        LIBSSH2_SFTP_HANDLE *h = r_open(path, LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_EXCL,
                                        LIBSSH2_SFTP_S_IRUSR | LIBSSH2_SFTP_S_IWUSR |
                                        LIBSSH2_SFTP_S_IRGRP | LIBSSH2_SFTP_S_IROTH);
        if (!h) return -1;
        r_close(h);
        return 0;
    }
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    CloseHandle(h);
    return 0;
}

static int path_eq(int remote, const char *a, const char *b) {
    return remote ? strcmp(a, b) == 0 : _stricmp(a, b) == 0;
}
// child が parent 自身かその下か
static int path_within(int remote, const char *child, const char *parent) {
    size_t n = strlen(parent);
    if ((remote ? strncmp(child, parent, n) : _strnicmp(child, parent, n)) != 0) return 0;
    return child[n] == '\0' || child[n] == (remote ? '/' : '\\');
}

// 同じフォルダへのコピー用の名前: main.c → main_copy.c → main_copy2.c ...
static void unique_copy_name(int remote, const char *dir, const char *name, int is_dir,
                             char *out, size_t sz) {
    const char *dot = is_dir ? NULL : strrchr(name, '.');
    if (dot == name) dot = NULL;  // ".bashrc" は拡張子扱いしない
    int stem = dot ? (int)(dot - name) : (int)strlen(name);
    for (int k = 1; k < 1000; k++) {
        char sfx[16];
        if (k == 1) safe_copy(sfx, sizeof(sfx), "_copy");
        else snprintf(sfx, sizeof(sfx), "_copy%d", k);
        snprintf(out, sz, "%.*s%s%s", stem, name, sfx, dot ? dot : "");
        char full[1600];
        path_join(remote, dir, out, full, sizeof(full));
        if (!fs_stat(remote, full, NULL)) return;
    }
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

// c / x: マーク（なければ選択中の 1 件）を覚える。マークは外す
static void clip_set(int cut) {
    FilerPane *p = AP;
    if (is_drive_list(p)) { fmsg(1, "Drives cannot be copied. Open a folder first."); return; }
    static FilerEntry *tg[FILER_MAX];
    int n = pane_targets(p, tg);
    if (!n) { fmsg(1, "Nothing selected"); return; }
    g_clip.count = n; g_clip.cut = cut; g_clip.is_remote = p->is_remote;
    safe_copy(g_clip.dir, sizeof(g_clip.dir), p->path);
    for (int i = 0; i < n; i++) { g_clip.items[i] = *tg[i]; g_clip.items[i].marked = 0; }
    clear_marks(p);
    if (n == 1) fmsg(0, "%s %s - press p in the destination folder", cut ? "Cut:" : "Copied:", g_clip.items[0].name);
    else        fmsg(0, "%s %d items - press p in the destination folder", cut ? "Cut" : "Copied", n);
}

// p: 覚えたものをアクティブなペインのフォルダへ貼り付ける（ローカル↔リモートの転送も）
static void paste_clip(void) {
    FilerPane *p = AP;
    if (!g_clip.count) { fmsg(1, "Nothing to paste (c: copy / x: cut first)"); return; }
    if (is_drive_list(p)) { fmsg(1, "Open a folder first (cannot paste into the drive list)"); return; }
    int sr = g_clip.is_remote, dr = p->is_remote, cut = g_clip.cut, n = g_clip.count;
    int same_dir = sr == dr && path_eq(dr, g_clip.dir, p->path);
    if (same_dir && cut) { fmsg(1, "Already in this folder"); return; }

    static char dname[FILER_MAX][512];
    static int exists[FILER_MAX], bad[FILER_MAX], okd[FILER_MAX];
    static FilerEntry *items[FILER_MAX];
    int nex = 0, nbad = 0;
    for (int i = 0; i < n; i++) {
        FilerEntry *e = &g_clip.items[i];
        char src[1600], dst[1600];
        items[i] = e; exists[i] = bad[i] = okd[i] = 0;
        if (same_dir) { unique_copy_name(dr, p->path, e->name, e->is_dir, dname[i], sizeof(dname[i])); continue; }
        safe_copy(dname[i], sizeof(dname[i]), e->name);
        path_join(sr, g_clip.dir, e->name, src, sizeof(src));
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
    dlg_add(&dl, "From: [%s] %.1000s", sr ? "Remote" : "Local", g_clip.dir);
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
        if (mode == 'c') { fmsg(0, "Canceled"); return; }
    } else if (!confirm_dialog(g_fu.cols, g_fu.rows, cut ? C_YEL : C_TITLE,
                               cut ? "Move?" : "Copy?", dl.ptr, dl.n)) {
        fmsg(0, "Canceled"); return;
    }
    filer_draw();  // ダイアログを消す

    int done = 0, failed = nbad, skipped = 0, started = 0;
    for (int i = 0; i < n; i++) {
        if (bad[i]) continue;
        if (exists[i] && mode == 's') { skipped++; continue; }
        FilerEntry *e = items[i];
        char src[1600], dst[1600], lbl[320];
        path_join(sr, g_clip.dir, e->name, src, sizeof(src));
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
        if (cut && sr == dr) {
            rc = fs_rename(dr, src, dst);
            if (rc != 0 && !dr) {  // 別ドライブのフォルダなど: コピーしてから消す
                rc = fs_copy(sr, src, dr, dst, e->is_dir);
                if (rc == 0) rc = fs_delete(sr, src, e->is_dir, e->is_link);
            }
        } else {
            rc = fs_copy(sr, src, dr, dst, e->is_dir);
            if (rc == 0 && cut) rc = fs_delete(sr, src, e->is_dir, e->is_link);
        }
        if (rc == 0) { done++; okd[i] = 1; } else failed++;
    }
    if (started) progress_stop();

    int first = -1;
    for (int i = 0; i < n; i++) if (okd[i]) { first = i; break; }
    char first_name[512] = "";
    if (first >= 0) safe_copy(first_name, sizeof(first_name), dname[first]);
    if (cut) {  // 移動できたものはクリップボードから外す（失敗・飛ばしたものは p でやり直せる）
        int k = 0;
        for (int i = 0; i < n; i++) if (!okd[i]) g_clip.items[k++] = g_clip.items[i];
        g_clip.count = k;
    }
    pane_reload(&g_panes[0]);
    pane_reload(&g_panes[1]);
    if (first_name[0]) pane_select_name(p, first_name);
    char sk[32] = "";
    if (skipped) snprintf(sk, sizeof(sk), ", %d skipped", skipped);
    if (failed) fmsg(1, "%s: %d done, %d failed%s", verb, done, failed, sk);
    else        fmsg(0, "%s %d item%s%s", cut ? "Moved" : "Copied", done, done == 1 ? "" : "s", sk);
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
    for (int i = 0; i < n; i++) {
        FilerEntry *e = tg[i];
        char path[1600], lbl[320];
        path_join(p->is_remote, p->path, e->name, path, sizeof(path));
        if (n > 1) snprintf(lbl, sizeof(lbl), "Delete [%d/%d] %.200s", i + 1, n, e->name);
        else       snprintf(lbl, sizeof(lbl), "Delete: %.200s", e->name);
        if (i == 0) progress_start(g_fu.rows, lbl); else progress_set_label(lbl);
        if (fs_delete(p->is_remote, path, e->is_dir, e->is_link) == 0) done++; else failed++;
    }
    progress_stop();
    pane_reload(p);
    FilerPane *o = &g_panes[1 - g_fu.active];
    if (o->is_remote == p->is_remote) pane_reload(o);
    if (failed) fmsg(1, "Delete: %d done, %d failed", done, failed);
    else        fmsg(0, "Deleted %d item%s", done, done == 1 ? "" : "s");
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

static void filer_help(void);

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

// ---- ヘルプ ---------------------------------------------------
static void filer_help(void) {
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
        "    c / x                  Copy / cut to the clipboard (Copy N / Cut N in the status line)",
        "    p                      Paste into this pane's folder: Local <-> Remote transfers too.",
        "                           Always asks first; if names clash: Overwrite / Skip existing / Cancel.",
        "                           A copy pasted into the same folder gets a _copy name.",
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

// ===== ファイラーメインループ =================================
static void run_filer(LIBSSH2_SESSION *session, Connection *c) {
    g_ses = session;
    detect_dir_color();
    while (!(g_sftp = libssh2_sftp_init(session)) && ssh_again()) Sleep(10);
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

    // 2 回目以降は前回の場所から（同じ接続の間）
    if (!inited) {
        memset(g_panes, 0, sizeof(g_panes));
        init_local_path(g_panes[0].path, sizeof(g_panes[0].path));
        safe_copy(g_panes[1].path, sizeof(g_panes[1].path), g_fu.rhome);
        inited = 1;
    }
    g_panes[0].is_remote = 0;
    g_panes[1].is_remote = 1;
    if (pane_list(&g_panes[0], 1) < 0) {
        safe_copy(g_panes[0].path, sizeof(g_panes[0].path), g_fu.lhome);
        pane_list(&g_panes[0], 0);
    }
    if (pane_list(&g_panes[1], 1) < 0) {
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
        case 'c': clip_set(0); break;
        case 'x': clip_set(1); break;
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

// ===== SSH スレッド ===========================================
// run_shell が作るスレッドが使う接続（スレッドはすべて run_shell の中で終わりを待つ）
static LIBSSH2_SESSION *g_ssh_session;
static LIBSSH2_CHANNEL *g_ssh_channel;
static int              g_keepalive;   // keepalive 間隔（秒）。0 = 無効

// buf の i バイト目から s が始まるか
static int seq_at(const char *buf, int n, int i, const char *s) {
    int l = (int)strlen(s);
    return i + l <= n && memcmp(buf + i, s, l) == 0;
}

// サーバー出力から代替スクリーンの使用状況（ESC[?1049h/l・旧式の ESC[?47h/l）と
// 自動折り返し（ESC[?7h/l）を追跡する
static void scan_cursor_mode(const char *buf, int n) {
    for (int i = 0; i < n; i++) {
        if (buf[i] != '\x1b') continue;
        if (seq_at(buf, n, i, ESC "[?1049h") || seq_at(buf, n, i, ESC "[?47h")) {
            g_in_alt_screen = 1;
        } else if (seq_at(buf, n, i, ESC "[?1049l") || seq_at(buf, n, i, ESC "[?47l")) {
            g_in_alt_screen = 0;
            g_cursor_needs_reset = 1;
        } else if (seq_at(buf, n, i, ESC "[?7h")) {
            g_autowrap_off = 0;
        } else if (seq_at(buf, n, i, ESC "[?7l")) {
            g_autowrap_off = 1;
        }
    }
}

// PTY サイズを送る（リモートに SIGWINCH が届く）
static void send_pty_size(int cols, int rows) {
    int rc;
    EnterCriticalSection(&g_ssh_cs);
    SSH_RETRY(rc, libssh2_channel_request_pty_size(g_ssh_channel, cols, rows));
    LeaveCriticalSection(&g_ssh_cs);
}

// サーバー → コンソール。ファイラー中は止まる（g_recv_paused で知らせる）
static DWORD WINAPI recv_thread(LPVOID arg) {
    (void)arg;
    char buf[4096];
    while (g_running && !libssh2_channel_eof(g_ssh_channel)) {
        if (g_filer_active) {
            SetEvent(g_recv_paused);
            while (g_filer_active && g_running) Sleep(50);
            ResetEvent(g_recv_paused);
            continue;
        }
        EnterCriticalSection(&g_ssh_cs);
        ssize_t n = libssh2_channel_read(g_ssh_channel, buf, sizeof(buf));
        LeaveCriticalSection(&g_ssh_cs);
        if (n == LIBSSH2_ERROR_EAGAIN) { Sleep(10); continue; }
        if (n <= 0) break;
        scan_cursor_mode(buf, (int)n);
        wprint_n(buf, (size_t)n);
        if (g_cursor_needs_reset) {   // vim 等の終了後: カーソル形状・点滅・自動折り返しを既定に戻す
            g_cursor_needs_reset = 0;
            g_autowrap_off = 0;
            wprint(ESC "[0 q" ESC "[?7h");
        }
        if (!g_in_alt_screen && g_autowrap_off) {   // 代替スクリーン外で折り返しが無効のまま → 戻す
            g_autowrap_off = 0;
            wprint(ESC "[?7h");
        }
    }
    g_running = 0;
    return 0;
}

// 200ms ごとにコンソールのサイズ変化を PTY に伝え、keepalive を送る
static DWORD WINAPI resize_thread(LPVOID arg) {
    (void)arg;
    int pc = 0, pr = 0;
    get_console_size(&pc, &pr);
    if (g_keepalive > 0) libssh2_keepalive_config(g_ssh_session, 0, (unsigned)g_keepalive);
    while (g_running) {
        Sleep(200);
        if (g_filer_active) continue;
        int c, r;
        get_console_size(&c, &r);
        if (c != pc || r != pr) { pc = c; pr = r; send_pty_size(c, r); }
        if (g_keepalive > 0) {
            int next_sec;
            EnterCriticalSection(&g_ssh_cs);
            libssh2_keepalive_send(g_ssh_session, &next_sec);
            LeaveCriticalSection(&g_ssh_cs);
        }
    }
    return 0;
}

// コンソール → サーバー。ReadFile（ANSI 読み取り）は入力 CP=65001 のとき conhost が非 ASCII を NUL に
// 化かすため、ReadConsoleW で UTF-16 のまま受けて自前で UTF-8 化する。
// ファイラーのホットキーを受けたら g_filer_event で知らせ、g_filer_done まで待つ
static DWORD WINAPI send_thread(LPVOID arg) {
    (void)arg;
    wchar_t wbuf[256], hi = 0;   // hi: 読み取りの境目で分かれた上位サロゲート
    char buf[256 * 3 + 4];
    while (g_running) {
        DWORD wn;
        if (!ReadConsoleW(g_hIn, wbuf, 256, &wn, NULL) || wn == 0) continue;   // 終了時は CancelIoEx で抜ける
        int n = utf16_to_utf8(wbuf, (int)wn, buf, &hi);
        if (n == 0) continue;   // 上位サロゲートだけ → 次の読み取りを待つ
        if (n == g_filer_seq_len && memcmp(buf, g_filer_seq, n) == 0) {
            g_filer_active = 1;
            SetEvent(g_filer_event);
            WaitForSingleObject(g_filer_done, INFINITE);   // run_shell は終了時にも立てる
            continue;
        }
        int ok = 1;
        EnterCriticalSection(&g_ssh_cs);
        for (int sent = 0; sent < n; ) {
            ssize_t rc;
            SSH_RETRY(rc, libssh2_channel_write(g_ssh_channel, buf + sent, n - sent));
            if (rc < 0) { ok = 0; break; }
            sent += (int)rc;
        }
        LeaveCriticalSection(&g_ssh_cs);
        if (!ok) break;
    }
    g_running = 0;
    return 0;
}

// ===== TCP 接続 ===============================================
static SOCKET connect_tcp(const char *host, int port) {
    struct addrinfo hints = {0}, *res, *rp;
    hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
    char portstr[8]; snprintf(portstr, sizeof(portstr), "%d", port);
    if (getaddrinfo(host, portstr, &hints, &res) != 0) return INVALID_SOCKET;
    SOCKET sock = INVALID_SOCKET;
    for (rp = res; rp; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock == INVALID_SOCKET) continue;
        if (connect(sock, rp->ai_addr, (int)rp->ai_addrlen) == 0) break;
        closesocket(sock); sock = INVALID_SOCKET;
    }
    freeaddrinfo(res); return sock;
}

// ===== SSH 接続メイン =========================================
// 認証。成功で 0。
// まず "none" 認証を試す（パスワード不要なサーバーならここで終わる）。パスワード認証で未保存なら
// 空パスワードを試し、失敗したときだけその場で入力させる（c は呼び出し側のコピーなので保存はされない）
static int ssh_auth(LIBSSH2_SESSION *session, Connection *c) {
    int rc;
    while (!libssh2_userauth_list(session, c->user, (unsigned)strlen(c->user)) &&
           libssh2_session_last_errno(session) == LIBSSH2_ERROR_EAGAIN) Sleep(10);
    if (libssh2_userauth_authenticated(session)) return 0;
    if (c->auth_type == AUTH_PUBKEY) {
        SSH_RETRY(rc, libssh2_userauth_publickey_fromfile(session, c->user, NULL, c->keyfile,
                                                          c->passphrase[0] ? c->passphrase : NULL));
        return rc;
    }
    SSH_RETRY(rc, libssh2_userauth_password(session, c->user, c->pass));
    if (rc && !c->pass[0]) {
        char prompt[400];
        snprintf(prompt, sizeof(prompt), " %s@%s's password: ", c->user, c->host);
        read_password(prompt, c->pass, sizeof(c->pass));
        SSH_RETRY(rc, libssh2_userauth_password(session, c->user, c->pass));
    }
    return rc;
}

// シェルを動かし（F12 でファイラーも）、切断されたら戻る
static void run_shell(LIBSSH2_SESSION *session, LIBSSH2_CHANNEL *channel, Connection *c) {
    g_ssh_session = session;
    g_ssh_channel = channel;
    g_keepalive   = c->keepalive;
    InitializeCriticalSection(&g_ssh_cs);
    g_filer_event = CreateEvent(NULL, TRUE,  FALSE, NULL);
    g_filer_done  = CreateEvent(NULL, FALSE, FALSE, NULL);
    g_recv_paused = CreateEvent(NULL, TRUE,  FALSE, NULL);
    g_running = 1;
    g_filer_active = 0;
    g_in_alt_screen = 0;
    g_autowrap_off  = 0;
    console_raw();

    HANDLE threads[3] = {
        CreateThread(NULL, 0, recv_thread,   NULL, 0, NULL),
        CreateThread(NULL, 0, send_thread,   NULL, 0, NULL),
        CreateThread(NULL, 0, resize_thread, NULL, 0, NULL),
    };
    while (threads[0] && threads[1] && threads[2]) {
        HANDLE h[3] = { threads[0], threads[1], g_filer_event };
        if (WaitForMultipleObjects(3, h, FALSE, INFINITE) != WAIT_OBJECT_0 + 2) break;  // 受信・送信が終わった = 切断

        WaitForSingleObject(g_recv_paused, 500);
        console_unraw();
        EnterCriticalSection(&g_ssh_cs);   // ファイラー中は他のスレッドに libssh2 を触らせない
        run_filer(session, c);
        LeaveCriticalSection(&g_ssh_cs);
        g_filer_active = 0;
        g_in_alt_screen = 0;  // 再描画後はリセット（SIGWINCH でリモートが再設定する）
        // vim 等に再描画させる: +1 してすぐ戻すことで SIGWINCH を 2 回送る
        int cols, rows;
        get_console_size(&cols, &rows);
        send_pty_size(cols, rows + 1);
        Sleep(80);
        send_pty_size(cols, rows);
        ResetEvent(g_filer_event);
        console_raw();
        SetEvent(g_filer_done);
    }

    g_running = 0;
    SetEvent(g_filer_done);    // ホットキーと切断が重なったとき send_thread が待ったままにならないように
    CancelIoEx(g_hIn, NULL);   // send_thread の ReadConsoleW を解除
    for (int i = 0; i < 3; i++)
        if (threads[i]) { WaitForSingleObject(threads[i], 3000); CloseHandle(threads[i]); }
    CloseHandle(g_filer_event); CloseHandle(g_filer_done); CloseHandle(g_recv_paused);
    DeleteCriticalSection(&g_ssh_cs);
    // リモートが代替スクリーンのまま切れた場合（vim 中の切断等）は元画面に戻す
    if (g_in_alt_screen) { wprint(ESC "[?1049l"); g_in_alt_screen = 0; }
    // 属性・カーソル形状・表示・自動折り返しをデフォルトに戻す
    wprint(RESET ESC "[0 q" ESC "[?25h" ESC "[?7h");
    console_unraw();
}

static int do_ssh(Connection *c) {
    wprintf2(CLEAR C_DIM " Connecting to %s@%s:%d [%s]...\r\n" RESET,
             c->user, c->host, c->port,
             c->auth_type == AUTH_PUBKEY ? "pubkey" : "password");

    SOCKET sock = connect_tcp(c->host, c->port);
    if (sock == INVALID_SOCKET) {
        wprint(C_ERR " TCP connect failed.\r\n" RESET); Sleep(1500); return -1;
    }
    LIBSSH2_SESSION *session = libssh2_session_init();
    if (!session) {
        closesocket(sock);
        wprint(C_ERR " libssh2 init failed.\r\n" RESET); Sleep(1500); return -1;
    }
    libssh2_session_set_blocking(session, 0);

    LIBSSH2_CHANNEL *channel = NULL;
    const char *err = NULL;
    int rc;
    SSH_RETRY(rc, libssh2_session_handshake(session, (libssh2_socket_t)sock));
    if (rc) err = "Handshake failed.";
    else if (ssh_auth(session, c)) err = "Authentication failed.";
    else {
        while (!(channel = libssh2_channel_open_session(session)) &&
               libssh2_session_last_errno(session) == LIBSSH2_ERROR_EAGAIN) Sleep(10);
        if (!channel) err = "Could not open a channel.";
    }
    if (!err) {
        int cols, rows;
        get_console_size(&cols, &rows);
        SSH_RETRY(rc, libssh2_channel_request_pty_ex(channel, "xterm-256color", 14,
                                                     NULL, 0, cols, rows, 0, 0));
        if (rc == 0) SSH_RETRY(rc, libssh2_channel_shell(channel));
        if (rc) err = "Could not start the shell.";
    }

    if (err) { wprintf2(C_ERR " %s\r\n" RESET, err); Sleep(1500); }
    else run_shell(session, channel, c);

    // 後片付け（非ブロッキングなので EAGAIN の間は呼び直す。放ると解放されずに残る）
    if (channel) channel_close_free(channel);
    SSH_RETRY_CLEANUP(rc, libssh2_session_disconnect(session, "Normal Shutdown"));
    SSH_RETRY_CLEANUP(rc, libssh2_session_free(session));
    closesocket(sock);
    if (err) return -1;
    // sshftp に制御が戻った（＝終了した）ことが一目で分かるよう色付きで表示
    wprintf2("\r\n" C_YEL "[sshftp] Connection to %s@%s:%d closed." RESET "\r\n"
             C_YEL "[sshftp] Exited." RESET "\r\n",
             c->user, c->host, c->port);
    return 0;
}

// ===== main ===================================================
static void usage(const char *prog) {
    fprintf(stderr, "Usage:\n");
    fprintf(stderr, "  %s [--filer-key=KEY]                              # manager\n", prog);
    fprintf(stderr, "  %s [--filer-key=KEY] <host> <port> <user> [pass]\n", prog);
    fprintf(stderr, "  %s [--filer-key=KEY] <host> <port> <user> pubkey <keyfile> [pass]\n", prog);
    fprintf(stderr, "  KEY: f9, f10, f11, f12 (default), ctrl-g, ...\n");
}

int main(int argc, char *argv[]) {
    init_config_path();

    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--filer-key=", 12) == 0) {
            parse_hotkey(argv[i] + 12);
            for (int j = i; j < argc - 1; j++) argv[j] = argv[j+1];
            argc--; i--;
        }
    }

    WSADATA wsa; WSAStartup(MAKEWORD(2, 2), &wsa);
    libssh2_init(0);
    tui_init();

    if (argc == 1) {
        load_connections();
        Connection *c = run_manager();
        if (c) { Connection copy = *c; do_ssh(&copy); }

    } else if (argc == 4 || (argc == 5 && strcmp(argv[4], "pubkey") != 0)) {
        Connection c = {0};
        safe_copy(c.name, sizeof(c.name), "direct");
        safe_copy(c.host, sizeof(c.host), argv[1]);
        c.port = atoi(argv[2]);
        safe_copy(c.user, sizeof(c.user), argv[3]);
        c.auth_type = AUTH_PASSWORD;
        if (argc == 5) safe_copy(c.pass, sizeof(c.pass), argv[4]);  // 省略時はログイン時に入力
        do_ssh(&c);

    } else if (argc >= 6 && strcmp(argv[4], "pubkey") == 0) {
        Connection c = {0};
        safe_copy(c.name,    sizeof(c.name),    "direct");
        safe_copy(c.host,    sizeof(c.host),    argv[1]);
        c.port = atoi(argv[2]);
        safe_copy(c.user,    sizeof(c.user),    argv[3]);
        c.auth_type = AUTH_PUBKEY;
        safe_copy(c.keyfile, sizeof(c.keyfile), argv[5]);
        if (argc == 7) safe_copy(c.passphrase, sizeof(c.passphrase), argv[6]);
        do_ssh(&c);

    } else {
        usage(argv[0]);
    }

    tui_restore();
    libssh2_exit();
    WSACleanup();
    return 0;
}
