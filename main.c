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
#define FILER_MAX       512
#define SFTP_DIR_MODE \
    (LIBSSH2_SFTP_S_IRWXU | LIBSSH2_SFTP_S_IRGRP | LIBSSH2_SFTP_S_IXGRP | \
     LIBSSH2_SFTP_S_IROTH | LIBSSH2_SFTP_S_IXOTH)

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
    uint64_t size;
    char     date[20];
} FilerEntry;

typedef struct {
    int        is_remote;
    char       path[1024];
    FilerEntry entries[FILER_MAX];
    int        count;
    int        selected;
    int        scroll;
    int        marked[FILER_MAX];  // スペースでマーク
} FilerPane;

typedef struct { LIBSSH2_CHANNEL *ch; char host[256]; } RecvArgs;
typedef struct { LIBSSH2_CHANNEL *ch; LIBSSH2_SESSION *session; int keepalive; } ResizeArgs;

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
// UTF-16 → UTF-8 変換。*hi は前回読み取り末尾で分断された上位サロゲート（無ければ 0）。
// 不正な（対にならない）サロゲートは U+FFFD にする。戻り値は出力バイト数。
static int utf16_to_utf8(const wchar_t *w, int n, char *out, wchar_t *hi) {
    int o = 0;
    for (int i = 0; i < n; i++) {
        unsigned cp = w[i];
        if (*hi) {
            if (cp >= 0xDC00 && cp <= 0xDFFF) {
                cp = 0x10000 + (((unsigned)*hi - 0xD800) << 10) + (cp - 0xDC00);
                *hi = 0;
            } else {
                *hi = 0;
                out[o++] = (char)0xEF; out[o++] = (char)0xBF; out[o++] = (char)0xBD;
            }
        }
        if (cp >= 0xD800 && cp <= 0xDBFF) { *hi = (wchar_t)cp; continue; }
        if (cp >= 0xDC00 && cp <= 0xDFFF) cp = 0xFFFD;
        if (cp < 0x80) {
            out[o++] = (char)cp;
        } else if (cp < 0x800) {
            out[o++] = (char)(0xC0 | (cp >> 6));
            out[o++] = (char)(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            out[o++] = (char)(0xE0 | (cp >> 12));
            out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (cp & 0x3F));
        } else {
            out[o++] = (char)(0xF0 | (cp >> 18));
            out[o++] = (char)(0x80 | ((cp >> 12) & 0x3F));
            out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (cp & 0x3F));
        }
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
    char *buf = malloc(sz + 1); if (!buf) { fclose(f); return; }
    fread(buf, 1, sz, f); buf[sz] = '\0'; fclose(f);
    const char *p = buf;
    while (g_conn_count < MAX_CONNECTIONS) {
        p = strchr(p, '{'); if (!p) break;
        const char *end = strchr(p + 1, '}'); if (!end) break;
        size_t bl = end - p + 1;
        char *blk = malloc(bl + 1); memcpy(blk, p, bl); blk[bl] = '\0';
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
        free(blk);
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

static char g_dir_color[40] = ESC "[1;34m";  // フォルダ色（LS_COLORS で上書き）

static void wprint(const char *s) {
    DWORD w; WriteConsoleA(g_hOut, s, (DWORD)strlen(s), &w, NULL);
}
static void wprintf2(const char *fmt, ...) {
    char buf[2048]; va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    wprint(buf);
}
static void move_xy(int r, int c) { wprintf2(ESC "[%d;%dH", r, c); }
static void clr_line(void)        { wprint(ESC "[2K"); }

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

static void draw_hline(int cols) {
    char line[512];
    int n = cols < (int)sizeof(line)-2 ? cols : (int)sizeof(line)-2;
    memset(line, '-', n); line[n] = '\0';
    wprint(line); wprint("\r\n");
}

// ===== コンソールモード管理 ===================================
static void tui_restore(void) {
    if (g_hIn  != INVALID_HANDLE_VALUE) SetConsoleMode(g_hIn,  g_orig_in_mode);
    if (g_hOut != INVALID_HANDLE_VALUE) SetConsoleMode(g_hOut, g_orig_out_mode);
}
static void tui_init(void) {
    g_hIn  = GetStdHandle(STD_INPUT_HANDLE);
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    GetConsoleMode(g_hIn,  &g_orig_in_mode);
    GetConsoleMode(g_hOut, &g_orig_out_mode);
    SetConsoleMode(g_hOut, ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    SetConsoleMode(g_hIn,  ENABLE_PROCESSED_INPUT  | ENABLE_EXTENDED_FLAGS);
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

// UTF-8 文字列の表示幅（全角=2）
static int utf8_str_width(const char *s) {
    const unsigned char *p = (const unsigned char *)s;
    int w = 0;
    while (*p) {
        unsigned cp; int bytes;
        if      (*p < 0x80) { cp = *p;        bytes = 1; }
        else if (*p < 0xE0) { cp = *p & 0x1F; bytes = 2; }
        else if (*p < 0xF0) { cp = *p & 0x0F; bytes = 3; }
        else                { cp = *p & 0x07; bytes = 4; }
        int i;
        for (i = 1; i < bytes && p[i]; i++) cp = (cp << 6) | (p[i] & 0x3F);
        w += utf8_display_width(cp); p += i;
    }
    return w;
}

static void wprint_w(const char *s, int width) {
    const unsigned char *p = (const unsigned char *)s;
    char buf[2048]; int bi = 0, used = 0;
    while (*p) {
        unsigned cp; int bytes;
        if      (*p < 0x80) { cp = *p;        bytes = 1; }
        else if (*p < 0xE0) { cp = *p & 0x1F; bytes = 2; }
        else if (*p < 0xF0) { cp = *p & 0x0F; bytes = 3; }
        else                { cp = *p & 0x07;  bytes = 4; }
        for (int i = 1; i < bytes && p[i]; i++) cp = (cp << 6) | (p[i] & 0x3F);
        int cw = utf8_display_width(cp);
        if (used + cw > width) break;
        if (bi + bytes < (int)sizeof(buf) - 1) { memcpy(buf + bi, p, bytes); bi += bytes; }
        used += cw; p += bytes;
    }
    buf[bi] = '\0';
    wprint(buf);
    int pad = width - used;
    if (pad > 0) {
        char spaces[512];
        if (pad > (int)sizeof(spaces)-1) pad = (int)sizeof(spaces)-1;
        memset(spaces, ' ', pad); spaces[pad] = '\0';
        wprint(spaces);
    }
}

// ===== キー入力 ===============================================
#define KEY_UP       1001
#define KEY_DOWN     1002
#define KEY_LEFT     1003
#define KEY_RIGHT    1004
#define KEY_ENTER    13
#define KEY_ESC      27
#define KEY_TAB      9
#define KEY_DEL      1008  // Delete キー（削除）
#define KEY_RESIZE   1009
#define KEY_SHIFT_UP   1010
#define KEY_SHIFT_DOWN 1011
#define KEY_HOTKEY     1012  // ファイラー起動キー（ファイラー内では終了キー）
#define KEY_MOUSE      1013  // マウスイベント（詳細は g_mouse）

// マウスイベント（read_key が KEY_MOUSE を返したときに有効）
// 入力モードに ENABLE_MOUSE_INPUT がある間だけ届く（ファイラー中のみ有効化）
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

static int read_key(void) {
    INPUT_RECORD ir; DWORD n;
    while (1) {
        ReadConsoleInput(g_hIn, &ir, 1, &n);
        if (n == 0) return 0;
        if (ir.EventType == WINDOW_BUFFER_SIZE_EVENT) return KEY_RESIZE;
        if (ir.EventType == MOUSE_EVENT) {
            if (decode_mouse(&ir.Event.MouseEvent)) return KEY_MOUSE;
            continue;
        }
        if (ir.EventType != KEY_EVENT || !ir.Event.KeyEvent.bKeyDown) continue;
        KEY_EVENT_RECORD *ke = &ir.Event.KeyEvent;
        // ホットキー検出（ファイラー内で同じキーを押すと終了）
        if (g_filer_vk  && ke->wVirtualKeyCode == g_filer_vk)     return KEY_HOTKEY;
        if (g_filer_ctrl_char && ke->uChar.AsciiChar == g_filer_ctrl_char) return KEY_HOTKEY;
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
            default:
                if (ke->uChar.AsciiChar) return (unsigned char)ke->uChar.AsciiChar;
        }
    }
}

// コンソールから 1 行読んで UTF-8 で返す（改行は除去）。
// ReadFile は入力 CP=65001 で非 ASCII を NUL に化かすため ReadConsoleW を使う。
// バッファに収まらない長い行は残りを読み捨てる（次の入力に漏れないように）。
static void read_console_line(char *out, size_t outsz, int echo) {
    DWORD mode = ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT;
    if (!echo) mode &= ~ENABLE_ECHO_INPUT;
    SetConsoleMode(g_hIn, mode);
    wchar_t w[512]; DWORD wn = 0;
    if (!ReadConsoleW(g_hIn, w, sizeof(w)/sizeof(w[0]) - 1, &wn, NULL)) wn = 0;
    int has_nl = 0;
    while (wn > 0 && (w[wn-1] == L'\r' || w[wn-1] == L'\n')) { wn--; has_nl = 1; }
    if (!has_nl && wn > 0) {  // 行の残りを捨てる
        wchar_t junk[256]; DWORD jn;
        while (ReadConsoleW(g_hIn, junk, 256, &jn, NULL) && jn > 0 &&
               junk[jn-1] != L'\n') ;
    }
    SetConsoleMode(g_hIn, ENABLE_PROCESSED_INPUT | ENABLE_EXTENDED_FLAGS);
    char tmp[sizeof(w)/sizeof(w[0]) * 3 + 4]; wchar_t hi = 0;
    int n = utf16_to_utf8(w, (int)wn, tmp, &hi);
    if (hi) { tmp[n++] = (char)0xEF; tmp[n++] = (char)0xBF; tmp[n++] = (char)0xBD; }
    tmp[n] = '\0';
    safe_copy(out, outsz, tmp);
}

static void readline_field(const char *prompt, char *dst, size_t dstsz, int secret) {
    wprint(prompt);
    char tmp[1600];
    read_console_line(tmp, sizeof(tmp), !secret);
    if (secret) wprint("\r\n");
    // 秘密項目は "-" 単独で空にする（Enter のみは現在値維持）
    if (secret && strcmp(tmp, "-") == 0) dst[0] = '\0';
    else if (tmp[0]) safe_copy(dst, dstsz, tmp);
}

// ===== 接続先マネージャー =====================================
static void draw_manager(int sel) {
    int cols; get_console_size(&cols, NULL);
    wprint(CLEAR C_TITLE " SSH Connection Manager\r\n" RESET);
    wprint(C_HELP " Up/Down:Select  Shift+Up/Down:Reorder  Enter:Connect"
                 "  N:New  E:Edit  D:Delete  Q:Quit\r\n");
    draw_hline(cols); wprint(RESET);
    if (g_conn_count == 0) {
        wprint(C_DIM "  (No connections. Press N to add.)\r\n" RESET);
    } else {
        for (int i = 0; i < g_conn_count; i++) {
            Connection *c = &g_conns[i];
            char addr[128];
            snprintf(addr, sizeof(addr), "%s@%s:%d", c->user, c->host, c->port);
            if (i == sel) wprint(C_SEL);
            // %-20s はバイト数で詰めるため、日本語名は表示幅で詰める（切り詰めはしない）
            int nw = utf8_str_width(c->name);
            wprint("  "); wprint_w(c->name, nw > 20 ? nw : 20);
            wprintf2("  %-36s  ", addr);
            wprint(c->auth_type == AUTH_PUBKEY ? C_YEL "[key]" RESET
                                               : C_DIM "[pw] " RESET);
            if (i == sel) wprint(RESET);
            wprint("\r\n");
        }
    }
    wprint("\r\n" C_DIM); draw_hline(cols); wprint(RESET);
}

static void edit_connection(Connection *c, int is_new) {
    int cols; get_console_size(&cols, NULL);
    wprint(CLEAR);
    wprint(is_new ? C_TITLE " Add New Connection\r\n" RESET
                  : C_TITLE " Edit Connection\r\n"    RESET);
    wprint(C_DIM); draw_hline(cols);
    wprint(" (Press Enter to keep current value)\r\n\r\n" RESET);
    char prompt[640];
    snprintf(prompt, sizeof(prompt), " %-16s [%s] : ", "Name", c->name);
    readline_field(prompt, c->name, sizeof(c->name), 0);
    snprintf(prompt, sizeof(prompt), " %-16s [%.200s] : ", "Host/IP", c->host);
    readline_field(prompt, c->host, sizeof(c->host), 0);
    char port_tmp[16] = {0};
    snprintf(prompt, sizeof(prompt), " %-16s [%d] : ", "Port", c->port);
    readline_field(prompt, port_tmp, sizeof(port_tmp), 0);
    if (port_tmp[0]) c->port = atoi(port_tmp);
    snprintf(prompt, sizeof(prompt), " %-16s [%s] : ", "User", c->user);
    readline_field(prompt, c->user, sizeof(c->user), 0);
    wprint("\r\n");
    while (1) {
        wprintf2(" Auth [%s] (P=Password / K=Pubkey) : ",
                 c->auth_type == AUTH_PUBKEY ? "Pubkey" : "Password");
        char ch[16]; read_console_line(ch, sizeof(ch), 1);
        if (!ch[0]) break;
        if (ch[0] == 'p' || ch[0] == 'P') { c->auth_type = AUTH_PASSWORD; break; }
        if (ch[0] == 'k' || ch[0] == 'K') { c->auth_type = AUTH_PUBKEY;   break; }
    }
    wprint("\r\n");
    wprint(C_DIM " ('-' = clear. Empty password = ask at login)\r\n" RESET);
    if (c->auth_type == AUTH_PASSWORD) {
        snprintf(prompt, sizeof(prompt), " %-16s [%s] : ",
                 "Password", c->pass[0] ? "********" : "(none)");
        readline_field(prompt, c->pass, sizeof(c->pass), 1);
        c->keyfile[0] = c->passphrase[0] = '\0';
    } else {
        snprintf(prompt, sizeof(prompt), " %-16s [%s] : ", "Private Key", c->keyfile);
        readline_field(prompt, c->keyfile, sizeof(c->keyfile), 0);
        snprintf(prompt, sizeof(prompt), " %-16s [%s] : ",
                 "Passphrase", c->passphrase[0] ? "********" : "(none)");
        readline_field(prompt, c->passphrase, sizeof(c->passphrase), 1);
        c->pass[0] = '\0';
    }
    wprint("\r\n");
    char ka_tmp[16] = {0};
    if (c->keepalive > 0)
        snprintf(prompt, sizeof(prompt), " %-16s [%d sec] : ", "Keepalive", c->keepalive);
    else
        snprintf(prompt, sizeof(prompt), " %-16s [off] : ", "Keepalive");
    wprint(C_DIM " (0=off, seconds between keepalive packets)\r\n" RESET);
    readline_field(prompt, ka_tmp, sizeof(ka_tmp), 0);
    if (ka_tmp[0]) c->keepalive = atoi(ka_tmp);
}

static void mgr_add(void) {
    if (g_conn_count >= MAX_CONNECTIONS) return;
    Connection *c = &g_conns[g_conn_count];
    memset(c, 0, sizeof(*c)); c->port = 22; c->keepalive = 60;
    edit_connection(c, 1);
    if (c->host[0] && c->user[0]) {
        g_conn_count++; save_connections();
        wprint(C_OK "\r\n Saved.\r\n" RESET);
    } else {
        wprint(C_ERR "\r\n host/user is empty, not saved.\r\n" RESET);
    }
    Sleep(800);
}
static void mgr_edit(int idx) {
    if (idx < 0 || idx >= g_conn_count) return;
    edit_connection(&g_conns[idx], 0);
    save_connections();
    wprint(C_OK "\r\n Saved.\r\n" RESET); Sleep(800);
}
static void mgr_del(int idx) {
    if (idx < 0 || idx >= g_conn_count) return;
    for (int i = idx; i < g_conn_count - 1; i++) g_conns[i] = g_conns[i+1];
    g_conn_count--; save_connections();
}

static Connection *run_manager(void) {
    int sel = 0;
    while (1) {
        if (sel >= g_conn_count) sel = g_conn_count - 1;
        if (sel < 0) sel = 0;
        draw_manager(sel);
        switch (read_key()) {
        case KEY_UP:   if (sel > 0) sel--; break;
        case KEY_DOWN: if (sel < g_conn_count - 1) sel++; break;
        case KEY_SHIFT_UP:
            if (sel > 0) {
                Connection tmp = g_conns[sel];
                g_conns[sel] = g_conns[sel-1]; g_conns[sel-1] = tmp;
                sel--; save_connections();
            }
            break;
        case KEY_SHIFT_DOWN:
            if (sel < g_conn_count - 1) {
                Connection tmp = g_conns[sel];
                g_conns[sel] = g_conns[sel+1]; g_conns[sel+1] = tmp;
                sel++; save_connections();
            }
            break;
        case KEY_ENTER:  if (g_conn_count > 0) return &g_conns[sel]; break;
        case KEY_RESIZE: break;
        case 'n': case 'N': mgr_add();     break;
        case 'e': case 'E': mgr_edit(sel); break;
        case 'd': case 'D': if (g_conn_count > 0) mgr_del(sel); break;
        case 'q': case 'Q': case KEY_ESC: return NULL;
        }
    }
}

// ===== SFTP ファイラー ========================================
static void fmt_size(uint64_t sz, char *out, size_t n) {
    if      (sz >= (uint64_t)1 << 30) snprintf(out, n, "%.1fG", sz / (double)(1<<30));
    else if (sz >= (uint64_t)1 << 20) snprintf(out, n, "%.1fM", sz / (double)(1<<20));
    else if (sz >= (uint64_t)1 << 10) snprintf(out, n, "%.1fK", sz / (double)(1<<10));
    else                              snprintf(out, n, "%llu",   (unsigned long long)sz);
}

// ローカルペインの初期ディレクトリを決定
// カレントディレクトリが Windows ディレクトリ配下（System32 等）の場合は
// %USERPROFILE% にフォールバック（ショートカット・管理者 PowerShell 対策）
static void init_local_path(char *out, size_t size) {
    char cwd[MAX_PATH] = "", windir[MAX_PATH] = "";
    DWORD n = GetCurrentDirectoryA(sizeof(cwd), cwd);
    UINT w = GetWindowsDirectoryA(windir, sizeof(windir));
    int bad = (n == 0 || n >= sizeof(cwd));
    if (!bad && w > 0 && _strnicmp(cwd, windir, w) == 0)
        bad = 1;  // C:\Windows 配下（System32 含む）
    if (bad) {
        n = GetEnvironmentVariableA("USERPROFILE", cwd, sizeof(cwd));
        if (n == 0 || n >= sizeof(cwd)) safe_copy(cwd, sizeof(cwd), "C:\\");
    }
    safe_copy(out, size, cwd);
}

static int entry_cmp(const void *a, const void *b) {
    const FilerEntry *ea = a, *eb = b;
    if (strcmp(ea->name, "..") == 0) return -1;
    if (strcmp(eb->name, "..") == 0) return  1;
    if (ea->is_dir != eb->is_dir) return eb->is_dir - ea->is_dir;
    return strcmp(ea->name, eb->name);
}

static int list_local(FilerPane *p) {
    p->count = 0;
    if (p->path[0] == '\0') {
        // ドライブ一覧モード
        DWORD mask = GetLogicalDrives();
        for (int d = 0; d < 26; d++) {
            if (!(mask & (1 << d))) continue;
            FilerEntry *e = &p->entries[p->count];
            snprintf(e->name, sizeof(e->name), "%c:", 'A' + d);
            e->is_dir = 1; e->size = 0; e->date[0] = '\0';
            if (++p->count >= FILER_MAX) break;
        }
        return 0;
    }
    // ".." を必ず追加（ドライブルートは FindFirstFile が返さないため）
    { FilerEntry *e = &p->entries[p->count];
      safe_copy(e->name, sizeof(e->name), "..");
      e->is_dir = 1; e->size = 0; e->date[0] = '\0'; p->count++; }

    char search[1200]; snprintf(search, sizeof(search), "%s\\*", p->path);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        FilerEntry *e = &p->entries[p->count];
        safe_copy(e->name, sizeof(e->name), fd.cFileName);
        e->is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        e->size   = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        SYSTEMTIME st; FileTimeToSystemTime(&fd.ftLastWriteTime, &st);
        snprintf(e->date, sizeof(e->date), "%04u-%02u-%02u",
                 st.wYear % 10000, st.wMonth % 100, st.wDay % 100);
        if (++p->count >= FILER_MAX) break;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    qsort(p->entries, p->count, sizeof(FilerEntry), entry_cmp);
    return 0;
}

static int list_remote(FilerPane *p, LIBSSH2_SESSION *session, LIBSSH2_SFTP *sftp) {
    p->count = 0;
    LIBSSH2_SFTP_HANDLE *dh;
    while (!(dh = libssh2_sftp_opendir(sftp, p->path))) {
        if (libssh2_session_last_error(session, NULL, NULL, 0) != LIBSSH2_ERROR_EAGAIN)
            return -1;
        Sleep(10);
    }
    char name[512]; LIBSSH2_SFTP_ATTRIBUTES attrs;
    while (p->count < FILER_MAX) {
        int rc;
        while ((rc = libssh2_sftp_readdir(dh, name, sizeof(name), &attrs))
               == LIBSSH2_ERROR_EAGAIN) Sleep(10);
        if (rc <= 0) break;
        if (strcmp(name, ".") == 0) continue;
        FilerEntry *e = &p->entries[p->count];
        safe_copy(e->name, sizeof(e->name), name);
        e->is_dir = LIBSSH2_SFTP_S_ISDIR(attrs.permissions);
        e->size   = (attrs.flags & LIBSSH2_SFTP_ATTR_SIZE) ? attrs.filesize : 0;
        if (attrs.flags & LIBSSH2_SFTP_ATTR_ACMODTIME) {
            time_t t = attrs.mtime; struct tm *tm = gmtime(&t);
            strftime(e->date, sizeof(e->date), "%Y-%m-%d", tm);
        } else safe_copy(e->date, sizeof(e->date), "----------");
        p->count++;
    }
    libssh2_sftp_closedir(dh);
    qsort(p->entries, p->count, sizeof(FilerEntry), entry_cmp);
    return 0;
}

static void pane_up(FilerPane *p) {
    if (p->is_remote) {
        if (strcmp(p->path, "/") == 0) return;
        char *last = strrchr(p->path, '/');
        if (!last) return;
        if (last == p->path) { last[1] = '\0'; return; }
        *last = '\0';
    } else {
        if (p->path[0] == '\0') return;
        char *last = strrchr(p->path, '\\');
        if (!last) return;
        if (last == p->path + 2 && p->path[1] == ':') { p->path[0] = '\0'; return; }
        *last = '\0';
        if (strlen(p->path) == 2 && p->path[1] == ':') strcat(p->path, "\\");
    }
}

static void pane_enter(FilerPane *p, const char *dir) {
    char tmp[1024]; size_t l = strlen(p->path);
    if (p->is_remote) {
        // ルート "/" のとき末尾スラッシュ除去不要、それ以外は除去
        if (l > 1 && p->path[l-1] == '/') p->path[l-1] = '\0';
        if (strcmp(p->path, "") == 0)  // ルートだった場合
            snprintf(tmp, sizeof(tmp), "/%s", dir);
        else
            snprintf(tmp, sizeof(tmp), "%s/%s", p->path, dir);
    } else if (p->path[0] == '\0') {
        snprintf(tmp, sizeof(tmp), "%s\\", dir);  // "C:" → "C:\"
    } else {
        if (l > 3 && p->path[l-1] == '\\') p->path[l-1] = '\0';
        snprintf(tmp, sizeof(tmp), "%s\\%s", p->path, dir);
    }
    safe_copy(p->path, sizeof(p->path), tmp);
}

static void pane_reload(FilerPane *p, LIBSSH2_SESSION *session, LIBSSH2_SFTP *sftp) {
    if (p->is_remote) list_remote(p, session, sftp);
    else              list_local(p);
    if (p->selected >= p->count) p->selected = p->count > 0 ? p->count - 1 : 0;
    memset(p->marked, 0, sizeof(p->marked));  // リロード時はマークをクリア
}

// ===== ファイル転送 ===========================================
static void progress_add_bytes(LONGLONG n);  // forward

static int upload_file(const char *lpath, const char *rpath,
                       LIBSSH2_SESSION *session, LIBSSH2_SFTP *sftp) {
    FILE *f = fopen(lpath, "rb"); if (!f) return -1;
    LIBSSH2_SFTP_HANDLE *rh;
    while (!(rh = libssh2_sftp_open(sftp, rpath,
                 LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC,
                 LIBSSH2_SFTP_S_IRUSR | LIBSSH2_SFTP_S_IWUSR |
                 LIBSSH2_SFTP_S_IRGRP | LIBSSH2_SFTP_S_IROTH))) {
        if (libssh2_session_last_error(session, NULL, NULL, 0) != LIBSSH2_ERROR_EAGAIN)
            { fclose(f); return -1; }
        Sleep(10);
    }
    char buf[32768]; size_t nr; int ok = 0;
    while ((nr = fread(buf, 1, sizeof(buf), f)) > 0) {
        size_t sent = 0;
        while (sent < nr) {
            int rc;
            while ((rc = libssh2_sftp_write(rh, buf+sent, nr-sent)) == LIBSSH2_ERROR_EAGAIN)
                Sleep(10);
            if (rc < 0) { ok = -1; goto up_done; }
            sent += rc;
            progress_add_bytes((LONGLONG)rc);
        }
    }
up_done:
    libssh2_sftp_close(rh); fclose(f); return ok;
}

static int download_file(const char *rpath, const char *lpath,
                         LIBSSH2_SESSION *session, LIBSSH2_SFTP *sftp) {
    LIBSSH2_SFTP_HANDLE *rh;
    while (!(rh = libssh2_sftp_open(sftp, rpath, LIBSSH2_FXF_READ, 0))) {
        if (libssh2_session_last_error(session, NULL, NULL, 0) != LIBSSH2_ERROR_EAGAIN)
            return -1;
        Sleep(10);
    }
    FILE *f = fopen(lpath, "wb");
    if (!f) { libssh2_sftp_close(rh); return -1; }
    char buf[32768]; int rc, ok = 0;
    while (1) {
        while ((rc = libssh2_sftp_read(rh, buf, sizeof(buf))) == LIBSSH2_ERROR_EAGAIN)
            Sleep(10);
        if (rc == 0) break;
        if (rc < 0) { ok = -1; break; }
        fwrite(buf, 1, rc, f);
        progress_add_bytes((LONGLONG)rc);
    }
    libssh2_sftp_close(rh); fclose(f);
    if (ok < 0) DeleteFileA(lpath);
    return ok;
}

// ===== ディレクトリ操作（再帰） ===============================
static int delete_local_recursive(const char *path) {
    char search[1200]; snprintf(search, sizeof(search), "%s\\*", path);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(search, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
            char child[1200]; snprintf(child, sizeof(child), "%s\\%s", path, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                delete_local_recursive(child);
            else DeleteFileA(child);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    return RemoveDirectoryA(path) ? 0 : -1;
}

static int delete_remote_recursive(const char *path,
                                   LIBSSH2_SESSION *session, LIBSSH2_SFTP *sftp) {
    LIBSSH2_SFTP_HANDLE *dh;
    while (!(dh = libssh2_sftp_opendir(sftp, path))) {
        if (libssh2_session_last_error(session, NULL, NULL, 0) != LIBSSH2_ERROR_EAGAIN)
            return -1;
        Sleep(10);
    }
    char name[512]; LIBSSH2_SFTP_ATTRIBUTES attrs;
    while (1) {
        int rc;
        while ((rc = libssh2_sftp_readdir(dh, name, sizeof(name), &attrs))
               == LIBSSH2_ERROR_EAGAIN) Sleep(10);
        if (rc <= 0) break;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        char child[1200]; snprintf(child, sizeof(child), "%s/%s", path, name);
        if (LIBSSH2_SFTP_S_ISDIR(attrs.permissions))
            delete_remote_recursive(child, session, sftp);
        else { int rc; while ((rc=libssh2_sftp_unlink(sftp,child))==LIBSSH2_ERROR_EAGAIN) Sleep(10); }
    }
    libssh2_sftp_closedir(dh);
    int rc;
    while ((rc = libssh2_sftp_rmdir(sftp, path)) == LIBSSH2_ERROR_EAGAIN) Sleep(10);
    return rc;
}

static int upload_dir(const char *lpath, const char *rpath,
                      LIBSSH2_SESSION *session, LIBSSH2_SFTP *sftp) {
    while (libssh2_sftp_mkdir(sftp, rpath, SFTP_DIR_MODE) == LIBSSH2_ERROR_EAGAIN) Sleep(10);
    char search[1200]; snprintf(search, sizeof(search), "%s\\*", lpath);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int ok = 0;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        char lc[1200], rc2[1200];
        snprintf(lc,  sizeof(lc),  "%s\\%s", lpath, fd.cFileName);
        snprintf(rc2, sizeof(rc2), "%s/%s",  rpath, fd.cFileName);
        ok |= (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            ? upload_dir(lc, rc2, session, sftp)
            : upload_file(lc, rc2, session, sftp);
    } while (FindNextFileA(h, &fd));
    FindClose(h); return ok;
}

static int download_dir(const char *rpath, const char *lpath,
                        LIBSSH2_SESSION *session, LIBSSH2_SFTP *sftp) {
    CreateDirectoryA(lpath, NULL);
    LIBSSH2_SFTP_HANDLE *dh;
    while (!(dh = libssh2_sftp_opendir(sftp, rpath))) {
        if (libssh2_session_last_error(session, NULL, NULL, 0) != LIBSSH2_ERROR_EAGAIN)
            return -1;
        Sleep(10);
    }
    char name[512]; LIBSSH2_SFTP_ATTRIBUTES attrs; int ok = 0;
    while (1) {
        int rc;
        while ((rc = libssh2_sftp_readdir(dh, name, sizeof(name), &attrs))
               == LIBSSH2_ERROR_EAGAIN) Sleep(10);
        if (rc <= 0) break;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        char rc2[1200], lc[1200];
        snprintf(rc2, sizeof(rc2), "%s/%s",  rpath, name);
        snprintf(lc,  sizeof(lc),  "%s\\%s", lpath, name);
        ok |= LIBSSH2_SFTP_S_ISDIR(attrs.permissions)
            ? download_dir(rc2, lc, session, sftp)
            : download_file(rc2, lc, session, sftp);
    }
    libssh2_sftp_closedir(dh); return ok;
}

static int copy_remote_dir(const char *src, const char *dst,
                           LIBSSH2_SESSION *session, LIBSSH2_SFTP *sftp) {
    while (libssh2_sftp_mkdir(sftp, dst, SFTP_DIR_MODE) == LIBSSH2_ERROR_EAGAIN) Sleep(10);
    LIBSSH2_SFTP_HANDLE *dh;
    while (!(dh = libssh2_sftp_opendir(sftp, src))) {
        if (libssh2_session_last_error(session, NULL, NULL, 0) != LIBSSH2_ERROR_EAGAIN)
            return -1;
        Sleep(10);
    }
    char tmpdir[MAX_PATH]; GetTempPathA(MAX_PATH, tmpdir);
    char name[512]; LIBSSH2_SFTP_ATTRIBUTES attrs; int ok = 0;
    while (1) {
        int rc;
        while ((rc = libssh2_sftp_readdir(dh, name, sizeof(name), &attrs))
               == LIBSSH2_ERROR_EAGAIN) Sleep(10);
        if (rc <= 0) break;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        char sc[1200], dc[1200];
        snprintf(sc, sizeof(sc), "%s/%s", src, name);
        snprintf(dc, sizeof(dc), "%s/%s", dst, name);
        if (LIBSSH2_SFTP_S_ISDIR(attrs.permissions)) {
            ok |= copy_remote_dir(sc, dc, session, sftp);
        } else {
            char tmpf[MAX_PATH + 216];
            snprintf(tmpf, sizeof(tmpf), "%s\\sftp_tmp_%.200s", tmpdir, name);
            if (download_file(sc, tmpf, session, sftp) == 0)
                ok |= upload_file(tmpf, dc, session, sftp);
            DeleteFileA(tmpf);
        }
    }
    libssh2_sftp_closedir(dh); return ok;
}

static int copy_local_dir(const char *src, const char *dst) {
    CreateDirectoryA(dst, NULL);
    char search[1200]; snprintf(search, sizeof(search), "%s\\*", src);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int ok = 0;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        char sc[1200], dc[1200];
        snprintf(sc, sizeof(sc), "%s\\%s", src, fd.cFileName);
        snprintf(dc, sizeof(dc), "%s\\%s", dst, fd.cFileName);
        ok |= (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            ? copy_local_dir(sc, dc)
            : (CopyFileA(sc, dc, FALSE) ? 0 : -1);
    } while (FindNextFileA(h, &fd));
    FindClose(h); return ok;
}

// ===== ファイラー描画 =========================================
static void draw_filer_entry(FilerPane *p, int idx, int is_active, int col, int w, int visible) {
    int r = idx - p->scroll;
    if (r < 0 || r >= visible) return;
    move_xy(r + 2, col);
    if (idx >= p->count) {
        char blank[512];
        int n = w < (int)sizeof(blank)-1 ? w : (int)sizeof(blank)-1;
        memset(blank, ' ', n); blank[n] = '\0'; wprint(blank); return;
    }
    FilerEntry *e = &p->entries[idx];
    int name_w = w - 23; if (name_w < 6) name_w = 6;
    char spart[12];
    if (e->is_dir) snprintf(spart, sizeof(spart), "%-9s", "<DIR>");
    else           fmt_size(e->size, spart, sizeof(spart));
    int is_sel    = (idx == p->selected);
    int is_marked = p->marked[idx];
    if      (is_sel && is_active) wprint(C_SEL);
    else if (is_sel)              wprint(C_DIM C_SEL);
    else if (is_marked)           wprint(C_YEL);
    else if (e->is_dir)           wprint(g_dir_color);
    // マーク中: {dir} / *file*、通常: [dir] /  file
    wprint(is_marked ? (e->is_dir ? "{" : "*") : (e->is_dir ? "[" : " "));
    wprint_w(e->name, name_w - 2);
    wprint(is_marked ? (e->is_dir ? "}" : "*") : (e->is_dir ? "]" : " "));
    wprintf2(" %9s %10s ", spart, e->date);
    wprint(RESET);
}

static void draw_filer_pane(FilerPane *p, int is_active, int col, int w, int visible) {
    move_xy(1, col);
    if (is_active) wprint(C_TITLE);
    char hdr[1200];
    snprintf(hdr, sizeof(hdr), "[%s] %s",
             p->is_remote ? "Remote" : "Local",
             p->path[0] ? p->path : "My Computer");
    wprint_w(hdr, w);
    wprint(RESET);
    for (int r = 0; r < visible; r++)
        draw_filer_entry(p, p->scroll + r, is_active, col, w, visible);
}

// ヘルプバー（全 ASCII。1 文字 = 1 桁なのでクリック位置をそのまま添字にできる）
#define FILER_HELP " c:Copy | m:Move | d:Del | Spc:Mark | ^A:All | Tab:Pane | /:Root | ~:Home | q:Close"

// ヘルプバーの x 桁目（1 始まり）にある項目のキーを返す（無ければ 0）
static int filer_help_key_at(int x) {
    static const struct { const char *tok; int key; } map[] = {
        {"c", 'c'}, {"m", 'm'}, {"d", 'd'}, {"Spc", ' '}, {"^A", 1},
        {"Tab", KEY_TAB}, {"/", '/'}, {"~", '~'}, {"q", 'q'},
    };
    const char *s = FILER_HELP;
    int len = (int)strlen(s), i = x - 1;
    if (i < 0 || i >= len || s[i] == '|') return 0;
    int b = i; while (b > 0 && s[b-1] != '|') b--;   // 項目の先頭
    while (s[b] == ' ') b++;
    const char *colon = strchr(s + b, ':');
    if (!colon) return 0;
    int tl = (int)(colon - (s + b));
    for (size_t k = 0; k < sizeof(map)/sizeof(map[0]); k++)
        if ((int)strlen(map[k].tok) == tl && strncmp(map[k].tok, s + b, tl) == 0)
            return map[k].key;
    return 0;
}

static void draw_filer(FilerPane panes[2], int active, int cols, int rows) {
    int w = (cols - 1) / 2, visible = rows - 3;
    wprint(ESC "[?25l" ESC "[H");
    draw_filer_pane(&panes[0], active == 0, 1,   w,        visible);
    draw_filer_pane(&panes[1], active == 1, w+2, cols-w-1, visible);
    for (int r = 1; r <= rows - 2; r++) { move_xy(r, w+1); wprint(C_DIM "|" RESET); }
    move_xy(rows-1, 1); wprint(C_DIM); draw_hline(cols); wprint(RESET);
    move_xy(rows, 1); clr_line();
    wprint(C_HELP FILER_HELP RESET);
    wprint(ESC "[?25h");
}

static void update_selection(FilerPane panes[2], int active, int old_sel, int cols, int rows) {
    int w = (cols - 1) / 2, visible = rows - 3;
    int col = (active == 0) ? 1 : w + 2;
    int pw  = (active == 0) ? w : cols - w - 1;
    FilerPane *ap = &panes[active];
    wprint(ESC "[?25l");
    draw_filer_entry(ap, old_sel,      1, col, pw, visible);
    draw_filer_entry(ap, ap->selected, 1, col, pw, visible);
    wprint(ESC "[?25h");
}

static void filer_status(int rows, const char *color, const char *msg) {
    move_xy(rows, 1); clr_line(); wprint(color); wprint(msg); wprint(RESET);
}

// ===== 確認ダイアログ =========================================
// 画面中央に枠付きのモーダルを重ねて Yes/No を選ばせる。戻り値 1=Yes, 0=No。
// Y=Yes、N/Esc/q=No、←→/Tab/h/l=ボタン切替、Enter=選択中のボタン（初期は No）。
// 枠は ASCII（罫線文字は East Asian Ambiguous で幅が端末依存のため）。
// 閉じた後の画面は呼び出し側で draw_filer() して消すこと。
static int confirm_dialog(int cols, int rows, const char *color,
                          const char *title, const char **lines, int nlines) {
    int inner = 30;
    for (int i = 0; i < nlines; i++) {
        int lw = utf8_str_width(lines[i]);
        if (lw > inner) inner = lw;
    }
    if (inner > cols - 8) inner = cols - 8;
    if (inner < 16) inner = 16;
    static char dashes[512];              // 末尾から n 文字ぶんを '-' の列として使う
    if (!dashes[0]) memset(dashes, '-', sizeof(dashes) - 1);
    if (inner > (int)sizeof(dashes) - 3) inner = (int)sizeof(dashes) - 3;
    int bw = inner + 4;                  // "| " + inner + " |"
    int bh = nlines + 5;                 // 上枠・空行・本文・空行・ボタン・下枠
    int top  = (rows - bh) / 2 + 1; if (top  < 1) top  = 1;
    int left = (cols - bw) / 2 + 1; if (left < 1) left = 1;
    int tw = utf8_str_width(title);
    if (tw > inner - 2) tw = inner - 2;
    int sel = 0;                          // 0=No, 1=Yes

    while (1) {
        int r = top;
        wprint(ESC "[?25l");
        // 上枠: +- Title ------+
        move_xy(r++, left);
        wprint(color); wprint("+- "); wprint_w(title, tw); wprint(" ");
        wprint(dashes + (sizeof(dashes) - 1) - (inner - tw - 1));
        wprint("+" RESET);
        // 空行・本文・空行（i=-1 と i=nlines が空行）
        for (int i = -1; i <= nlines; i++) {
            move_xy(r++, left);
            wprint(color); wprint("|" RESET " ");
            wprint_w((i >= 0 && i < nlines) ? lines[i] : "", inner);
            wprint(" "); wprint(color); wprint("|" RESET);
        }
        // ボタン行: [ Yes ]   [ No ]（16 桁）
        move_xy(r++, left);
        int padl = (inner - 16) / 2;
        wprint(color); wprint("|" RESET " "); wprint_w("", padl);
        wprint(sel == 1 ? C_SEL "[ Yes ]" RESET : "[ Yes ]");
        wprint("   ");
        wprint(sel == 0 ? C_SEL "[ No ]" RESET : "[ No ]");
        wprint_w("", inner - 16 - padl); wprint(" "); wprint(color); wprint("|" RESET);
        // 下枠
        move_xy(r++, left);
        wprint(color); wprint("+");
        wprint(dashes + (sizeof(dashes) - 1) - (inner + 2));
        wprint("+" RESET);

        int key = read_key();
        if (key == KEY_MOUSE) {
            // ボタン行（r-2）の [ Yes ] / [ No ] をクリック
            int by = r - 2, yx = left + 2 + padl, nx = yx + 10;
            if (g_mouse.button == 1 && g_mouse.y == by) {
                if (g_mouse.x >= yx && g_mouse.x < yx + 7) return 1;
                if (g_mouse.x >= nx && g_mouse.x < nx + 6) return 0;
            }
            continue;
        }
        switch (key) {
        case 'y': case 'Y': return 1;
        case 'n': case 'N': case 'q': case 'Q':
        case KEY_ESC: case KEY_HOTKEY: case KEY_RESIZE: case 0:
            return 0;
        case KEY_ENTER: return sel;
        case KEY_LEFT: case KEY_RIGHT: case KEY_TAB:
        case 'h': case 'H': case 'l': case 'L':
            sel = 1 - sel; break;
        default: break;
        }
    }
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

static void fmt_bytes(LONGLONG b, char *out, size_t sz) {
    if      (b < 1024LL)              snprintf(out, sz, "%lldB",   b);
    else if (b < 1024LL*1024)         snprintf(out, sz, "%.1fK",   (double)b/1024);
    else if (b < 1024LL*1024*1024)    snprintf(out, sz, "%.1fM",   (double)b/(1024*1024));
    else                              snprintf(out, sz, "%.1fG",   (double)b/(1024LL*1024*1024));
}

DWORD WINAPI progress_thread(LPVOID arg) {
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
        if (b > 0) fmt_bytes(b, bstr, sizeof(bstr));

        char line[512];
        if (bstr[0])
            snprintf(line, sizeof(line), " %s %s  %s", frames[fi], lbl, bstr);
        else
            snprintf(line, sizeof(line), " %s %s", frames[fi], lbl);
        fi = (fi + 1) % 4;

        move_xy(rows, 1); clr_line();
        wprint(C_YEL); wprint(line); wprint(RESET);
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

// マーク数カウント
static int pane_marked_count(FilerPane *p) {
    int n = 0;
    for (int i = 0; i < p->count; i++) if (p->marked[i]) n++;
    return n;
}

// 移動先ペインに同名のファイル/ディレクトリが存在するか
static int dst_exists(FilerPane *op, const char *name, LIBSSH2_SFTP *sftp) {
    char dst[1200];
    if (!op->is_remote) {
        snprintf(dst, sizeof(dst), "%s\\%s", op->path, name);
        return GetFileAttributesA(dst) != INVALID_FILE_ATTRIBUTES;
    }
    snprintf(dst, sizeof(dst), "%s/%s", op->path, name);
    LIBSSH2_SFTP_ATTRIBUTES attrs;
    int rc;
    while ((rc = libssh2_sftp_stat(sftp, dst, &attrs)) == LIBSSH2_ERROR_EAGAIN) Sleep(10);
    return rc == 0;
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

// 対象（マーク or 選択行）の概要行と一覧を追加する。
// op != NULL なら移動先の同名チェックも行い、上書きになる件数を返す。
// reserve: 一覧以外に必要な行数（画面に収まるよう一覧の件数を絞る）
static int dlg_add_targets(DlgLines *d, FilerPane *ap, int mc, const char *verb,
                           FilerPane *op, LIBSSH2_SFTP *sftp, int rows, int reserve) {
    int nfiles = 0, ndirs = 0, overwrite = 0;
    uint64_t bytes = 0;
    int first = -1;
    for (int i = 0; i < ap->count; i++) {
        if (mc ? !ap->marked[i] : i != ap->selected) continue;
        FilerEntry *e = &ap->entries[i];
        if (strcmp(e->name, "..") == 0) continue;
        if (first < 0) first = i;
        if (e->is_dir) ndirs++; else { nfiles++; bytes += e->size; }
    }
    int total = nfiles + ndirs;
    if (total == 0) return 0;
    char sz[32];

    if (total == 1) {
        FilerEntry *e = &ap->entries[first];
        int ex = op && dst_exists(op, e->name, sftp);
        if (ex) overwrite++;
        if (e->is_dir) dlg_add(d, "%s: %.500s/  <DIR>", verb, e->name);
        else { fmt_size(e->size, sz, sizeof(sz)); dlg_add(d, "%s: %.500s  (%s)", verb, e->name, sz); }
        return overwrite;
    }

    char sum[128] = "";
    fmt_size(bytes, sz, sizeof(sz));
    if (nfiles && ndirs)
        snprintf(sum, sizeof(sum), "%d files (%s), %d dirs", nfiles, sz, ndirs);
    else if (nfiles)
        snprintf(sum, sizeof(sum), "%d files (%s)", nfiles, sz);
    else
        snprintf(sum, sizeof(sum), "%d dirs", ndirs);
    dlg_add(d, "%s %d items: %s", verb, total, sum);

    // 一覧: 画面の高さ（枠 5 行 + 概要 + reserve）から表示件数を決める
    int maxlist = rows - 5 - 1 - reserve - 1;  // -1 は "... and N more" 用
    if (maxlist > 8) maxlist = 8;
    if (maxlist > DLG_MAX_LINES - d->n - reserve - 1) maxlist = DLG_MAX_LINES - d->n - reserve - 1;
    int shown = 0;
    for (int i = 0; i < ap->count; i++) {
        if (mc ? !ap->marked[i] : i != ap->selected) continue;
        FilerEntry *e = &ap->entries[i];
        if (strcmp(e->name, "..") == 0) continue;
        int ex = op && dst_exists(op, e->name, sftp);
        if (ex) overwrite++;
        if (shown >= maxlist) continue;  // 件数カウントのため走査は続ける
        if (e->is_dir) safe_copy(sz, sizeof(sz), "<DIR>");
        else fmt_size(e->size, sz, sizeof(sz));
        dlg_add(d, "  %.400s%s  %s%s", e->name, e->is_dir ? "/" : "", sz,
                ex ? "  [exists]" : "");
        shown++;
    }
    if (shown < total) dlg_add(d, "  ... and %d more", total - shown);
    return overwrite;
}

// ===== LS_COLORS からフォルダ色を取得 ========================
static void detect_dir_color(LIBSSH2_SESSION *session) {
    LIBSSH2_CHANNEL *ch;
    while (!(ch = libssh2_channel_open_session(session))) {
        if (libssh2_session_last_error(session, NULL, NULL, 0) != LIBSSH2_ERROR_EAGAIN)
            return;
        Sleep(10);
    }
    int rc;
    while ((rc = libssh2_channel_exec(ch, "echo $LS_COLORS")) == LIBSSH2_ERROR_EAGAIN)
        Sleep(10);
    if (rc != 0) { libssh2_channel_free(ch); return; }
    char buf[4096] = {0}; int total = 0;
    while (total < (int)sizeof(buf) - 1) {
        int n;
        while ((n = libssh2_channel_read(ch, buf + total, sizeof(buf) - 1 - total))
               == LIBSSH2_ERROR_EAGAIN) Sleep(10);
        if (n <= 0) break;
        total += n;
    }
    libssh2_channel_send_eof(ch);
    libssh2_channel_wait_eof(ch);
    libssh2_channel_wait_closed(ch);
    libssh2_channel_free(ch);
    const char *p = strstr(buf, "di=");
    if (!p) return;
    p += 3;
    char code[36]; int i = 0;
    while (*p && *p != ':' && *p != '\n' && *p != '\r' && i < 34) code[i++] = *p++;
    code[i] = '\0';
    if (i > 0) snprintf(g_dir_color, sizeof(g_dir_color), ESC "[%sm", code);
}

// ===== ファイラーメインループ =================================
static void run_filer(LIBSSH2_SESSION *session, Connection *c) {
    memset(&g_prog, 0, sizeof(g_prog));
    InitializeCriticalSection(&g_prog.cs);
    detect_dir_color(session);

    LIBSSH2_SFTP *sftp;
    while (!(sftp = libssh2_sftp_init(session))) {
        if (libssh2_session_last_error(session, NULL, NULL, 0) != LIBSSH2_ERROR_EAGAIN)
            { wprint(C_ERR " SFTP init failed\r\n" RESET); Sleep(1500); return; }
        Sleep(10);
    }

    FilerPane panes[2]; memset(panes, 0, sizeof(panes));
    panes[0].is_remote = 0; init_local_path(panes[0].path, sizeof(panes[0].path));
    panes[1].is_remote = 1; snprintf(panes[1].path, sizeof(panes[1].path), "/home/%s", c->user);
    list_local(&panes[0]);
    if (list_remote(&panes[1], session, sftp) < 0) {
        safe_copy(panes[1].path, sizeof(panes[1].path), "/");
        list_remote(&panes[1], session, sftp);
    }

    int cols, rows; get_console_size(&cols, &rows);
    int visible = rows - 3, active = 0;
    // vim 等が代替スクリーン未使用 → 代替スクリーンで元画面を保存・復元
    // vim 使用中（代替スクリーンをネストできない）→ 上書きし SIGWINCH で再描画
    int use_alt = !g_in_alt_screen;
    if (use_alt) wprint(ESC "[?1049h");
    wprint(ESC "[?25l" CLEAR ESC "[?25h");
    draw_filer(panes, active, cols, rows);

    int pending = 0;  // マウス操作から発行するキー（次の周回で通常キーとして処理）
    while (1) {
        int key = pending ? pending : read_key();
        pending = 0;
        FilerPane *ap = &panes[active];
        FilerPane *op = &panes[1 - active];
        int need_redraw = 1;

        switch (key) {
        case KEY_ESC: case 'q': case 'Q': case KEY_HOTKEY: goto filer_done;

        case KEY_MOUSE: {
            int w = (cols - 1) / 2;
            int mx = g_mouse.x, my = g_mouse.y;
            // ヘルプバーの項目クリック → そのキーを発行
            if (my == rows) {
                if (g_mouse.button == 1) pending = filer_help_key_at(mx);
                need_redraw = 0; break;
            }
            int pi = mx <= w ? 0 : (mx >= w + 2 ? 1 : -1);  // w+1 桁目は区切り線
            if (pi < 0) { need_redraw = 0; break; }
            FilerPane *mp = &panes[pi];
            // ホイール: マウス下のペインを 3 行スクロール（選択行は画面内に保つ）
            if (g_mouse.wheel) {
                int maxs = mp->count > visible ? mp->count - visible : 0;
                int ns = mp->scroll - g_mouse.wheel * 3;
                if (ns < 0) ns = 0;
                if (ns > maxs) ns = maxs;
                if (ns == mp->scroll) { need_redraw = 0; break; }
                mp->scroll = ns;
                if (mp->selected < ns) mp->selected = ns;
                if (mp->selected >= ns + visible) mp->selected = ns + visible - 1;
                break;
            }
            if (my == 1) {  // パス表示行: ペインを選択
                if (active == pi) need_redraw = 0; else active = pi;
                break;
            }
            if (my < 2 || my > visible + 1) { need_redraw = 0; break; }
            int idx = mp->scroll + (my - 2);
            int pane_changed = (active != pi);
            active = pi;
            if (idx >= mp->count) { if (!pane_changed) need_redraw = 0; break; }  // 空き行
            int old = mp->selected;
            mp->selected = idx;
            if (g_mouse.button == 2) {  // 右クリック: マーク切り替え
                if (strcmp(mp->entries[idx].name, "..") != 0)
                    mp->marked[idx] = !mp->marked[idx];
                break;
            }
            if (g_mouse.button == 1 && g_mouse.dbl) {  // ダブルクリック: ディレクトリに入る
                if (mp->entries[idx].is_dir) pending = KEY_ENTER;
                if (old == idx && !pane_changed) need_redraw = 0;
                break;
            }
            if (!pane_changed) {  // 同じペイン内の選択移動は差分描画
                if (old != idx) update_selection(panes, active, old, cols, rows);
                need_redraw = 0;
            }
            break;
        }

        case KEY_RESIZE:
            get_console_size(&cols, &rows); visible = rows - 3; break;

        case KEY_TAB: active = 1 - active; break;
        case KEY_LEFT:  if (active != 0) active = 0; else need_redraw = 0; break;
        case KEY_RIGHT: if (active != 1) active = 1; else need_redraw = 0; break;

        case 'k': case 'K':
        case KEY_UP: {
            if (ap->selected > 0) {
                int old = ap->selected--;
                if (ap->selected < ap->scroll) ap->scroll--;
                else { update_selection(panes, active, old, cols, rows); need_redraw = 0; }
            } else if (ap->count > 1) {  // 先頭 → 末尾へラップ
                int old = ap->selected;
                ap->selected = ap->count - 1;
                int ns = ap->count > visible ? ap->count - visible : 0;
                if (ns == ap->scroll) { update_selection(panes, active, old, cols, rows); need_redraw = 0; }
                else ap->scroll = ns;
            } else need_redraw = 0;
            break;
        }
        case 'j': case 'J':
        case KEY_DOWN: {
            if (ap->selected < ap->count - 1) {
                int old = ap->selected++;
                if (ap->selected >= ap->scroll + visible) ap->scroll++;
                else { update_selection(panes, active, old, cols, rows); need_redraw = 0; }
            } else if (ap->count > 1) {  // 末尾 → 先頭へラップ
                int old = ap->selected;
                ap->selected = 0;
                if (ap->scroll == 0) { update_selection(panes, active, old, cols, rows); need_redraw = 0; }
                else ap->scroll = 0;
            } else need_redraw = 0;
            break;
        }

        case 'l': case 'L':
        case KEY_ENTER: {
            if (ap->count == 0) break;
            FilerEntry *e = &ap->entries[ap->selected];
            if (!e->is_dir) break;
            if (strcmp(e->name, "..") == 0) pane_up(ap);
            else pane_enter(ap, e->name);
            ap->selected = ap->scroll = 0;
            pane_reload(ap, session, sftp);
            break;
        }

        case 'h': case 'H': case 8: {  // fd 互換: h / Backspace で親ディレクトリへ
            pane_up(ap);
            ap->selected = ap->scroll = 0;
            pane_reload(ap, session, sftp);
            break;
        }

        case '/': {  // fd 互換: ルートへ（ローカルはドライブ一覧）
            if (ap->is_remote) safe_copy(ap->path, sizeof(ap->path), "/");
            else               ap->path[0] = '\0';
            ap->selected = ap->scroll = 0;
            pane_reload(ap, session, sftp);
            break;
        }

        case '~': {  // fd 互換: ホームディレクトリへ
            if (ap->is_remote) {
                snprintf(ap->path, sizeof(ap->path), "/home/%s", c->user);
                ap->selected = ap->scroll = 0;
                pane_reload(ap, session, sftp);
                if (ap->count == 0) {  // /home/<user> がない → ルートへ
                    safe_copy(ap->path, sizeof(ap->path), "/");
                    pane_reload(ap, session, sftp);
                }
            } else {
                DWORD n = GetEnvironmentVariableA("USERPROFILE", ap->path, sizeof(ap->path));
                if (n == 0 || n >= sizeof(ap->path))
                    safe_copy(ap->path, sizeof(ap->path), "C:\\");
                ap->selected = ap->scroll = 0;
                pane_reload(ap, session, sftp);
            }
            break;
        }

        case 'c': case 'C':    // c=Copy
        case 'm': case 'M': {  // m=Move
            // 大文字を正規化（以降は key=='c'/'m' で Copy/Move を判別）
            if (key == 'C') key = 'c';
            if (key == 'M') key = 'm';
            if (ap->count == 0) break;
            int mc = pane_marked_count(ap);
            int err = 0;
            int total_files = 0;
            // 対象件数を数える
            for (int idx = 0; idx < ap->count; idx++)
                if (mc ? ap->marked[idx] : idx == ap->selected)
                    if (strcmp(ap->entries[idx].name, "..") != 0) total_files++;
            int cur_file = 0;
            if (total_files == 0) break;
            if (op->path[0] == '\0') {  // 移動先がドライブ一覧（My Computer）
                filer_status(rows, C_ERR, " Cannot copy to My Computer. Open a folder first.");
                Sleep(1200);
                break;
            }
            // 確認: Copy/Move とも常に、対象一覧・コピー元・コピー先・上書き有無を表示
            {
                const char *op_name = key == 'm' ? "Move" : "Copy";
                static DlgLines dl; dl.n = 0;
                // 一覧以外の行: 空行 + From + To (+ 空行 + 上書き警告)
                int overwrite = dlg_add_targets(&dl, ap, mc, op_name, op, sftp, rows, 5);
                dlg_add(&dl, "");
                dlg_add(&dl, "From: [%s] %.1024s", ap->is_remote ? "Remote" : "Local", ap->path);
                dlg_add(&dl, "To:   [%s] %.1024s", op->is_remote ? "Remote" : "Local", op->path);
                if (overwrite > 0) {
                    dlg_add(&dl, "");
                    if (total_files > 1)
                        dlg_add(&dl, "!! %d existing item(s) will be overwritten.", overwrite);
                    else
                        dlg_add(&dl, "!! Existing item will be overwritten.");
                } else if (key == 'm') {
                    dlg_add(&dl, "");
                    dlg_add(&dl, "Source will be removed after transfer.");
                }
                const char *title = overwrite > 0 ? (key == 'm' ? "Move & Overwrite?" : "Copy & Overwrite?")
                                                  : (key == 'm' ? "Move?" : "Copy?");
                const char *color = overwrite > 0 ? C_ERR : (key == 'm' ? C_YEL : C_TITLE);
                int ok = confirm_dialog(cols, rows, color, title, dl.ptr, dl.n);
                get_console_size(&cols, &rows); visible = rows - 3;  // ダイアログ中のリサイズ対策
                draw_filer(panes, active, cols, rows);  // ダイアログを消す
                if (!ok) {
                    filer_status(rows, C_DIM, " Canceled");
                    Sleep(500);
                    break;
                }
            }
            for (int idx = 0; idx < ap->count; idx++) {
                if (mc ? !ap->marked[idx] : idx != ap->selected) continue;
                FilerEntry *e = &ap->entries[idx];
                if (strcmp(e->name, "..") == 0) continue;
                cur_file++;
                char smsg[320];
                if (total_files > 1)
                    snprintf(smsg, sizeof(smsg), "%s [%d/%d] %s",
                             key=='c' ? "Copy" : "Move",
                             cur_file, total_files, e->name);
                else
                    snprintf(smsg, sizeof(smsg), "%s: %s",
                             key=='c' ? "Copy" : "Move", e->name);
                if (cur_file == 1) progress_start(rows, smsg);
                else               progress_set_label(smsg);
                int ok = -1;
                char src[1200], dst[1200];
                if (!ap->is_remote && op->is_remote) {
                    snprintf(src, sizeof(src), "%s\\%s", ap->path, e->name);
                    snprintf(dst, sizeof(dst), "%s/%s",  op->path, e->name);
                    ok = e->is_dir ? upload_dir(src,dst,session,sftp)
                                   : upload_file(src,dst,session,sftp);
                    if (ok==0 && key=='m')
                        e->is_dir ? (void)delete_local_recursive(src) : (void)DeleteFileA(src);
                } else if (ap->is_remote && !op->is_remote) {
                    snprintf(src, sizeof(src), "%s/%s",  ap->path, e->name);
                    snprintf(dst, sizeof(dst), "%s\\%s", op->path, e->name);
                    ok = e->is_dir ? download_dir(src,dst,session,sftp)
                                   : download_file(src,dst,session,sftp);
                    if (ok==0 && key=='m') {
                        if (e->is_dir) delete_remote_recursive(src,session,sftp);
                        else { int rc; while ((rc=libssh2_sftp_unlink(sftp,src))==LIBSSH2_ERROR_EAGAIN) Sleep(10); }
                    }
                } else if (ap->is_remote && op->is_remote) {
                    snprintf(src, sizeof(src), "%s/%s", ap->path, e->name);
                    snprintf(dst, sizeof(dst), "%s/%s", op->path, e->name);
                    if (key=='m' && !e->is_dir) {
                        int rc;
                        while ((rc=libssh2_sftp_rename(sftp,src,dst))==LIBSSH2_ERROR_EAGAIN) Sleep(10);
                        ok = rc==0 ? 0 : -1;
                    } else {
                        ok = copy_remote_dir(src,dst,session,sftp);
                        if (ok==0 && key=='m') delete_remote_recursive(src,session,sftp);
                    }
                } else {
                    snprintf(src, sizeof(src), "%s\\%s", ap->path, e->name);
                    snprintf(dst, sizeof(dst), "%s\\%s", op->path, e->name);
                    ok = e->is_dir ? copy_local_dir(src,dst)
                                   : (CopyFileA(src,dst,FALSE) ? 0 : -1);
                    if (ok==0 && key=='m')
                        e->is_dir ? (void)delete_local_recursive(src) : (void)DeleteFileA(src);
                }
                if (ok != 0) err = 1;
            }
            progress_stop();
            memset(ap->marked, 0, sizeof(ap->marked));
            pane_reload(op, session, sftp);
            if (key == 'm') pane_reload(ap, session, sftp);
            filer_status(rows, err ? C_ERR : C_OK, err ? " Error" : " Done");
            Sleep(700);
            break;
        }

        case 'd': case 'D':
        case KEY_DEL: {
            if (ap->count == 0) break;
            int mc = pane_marked_count(ap);
            if (ap->path[0] == '\0') break;  // ドライブ一覧は削除不可
            if (!mc && strcmp(ap->entries[ap->selected].name, "..") == 0) break;
            static DlgLines dl; dl.n = 0;
            // 一覧以外の行: 空行 + From + 空行 + 警告
            dlg_add_targets(&dl, ap, mc, "Delete", NULL, NULL, rows, 4);
            if (dl.n == 0) break;
            dlg_add(&dl, "");
            dlg_add(&dl, "From: [%s] %.1024s", ap->is_remote ? "Remote" : "Local", ap->path);
            dlg_add(&dl, "");
            dlg_add(&dl, "!! This cannot be undone.%s",
                    ap->is_remote ? "" : " (not moved to Recycle Bin)");
            int ok = confirm_dialog(cols, rows, C_ERR, "Delete?", dl.ptr, dl.n);
            get_console_size(&cols, &rows); visible = rows - 3;  // ダイアログ中のリサイズ対策
            draw_filer(panes, active, cols, rows);  // ダイアログを消す
            if (!ok) {
                filer_status(rows, C_DIM, " Canceled");
                Sleep(500);
                break;
            }
            {
                char dmsg[280];
                if (mc > 0)
                    snprintf(dmsg, sizeof(dmsg), "Delete %d files", mc);
                else
                    snprintf(dmsg, sizeof(dmsg), "Delete: %.200s",
                             ap->entries[ap->selected].name);
                progress_start(rows, dmsg);
            }
            for (int idx = 0; idx < ap->count; idx++) {
                if (mc ? !ap->marked[idx] : idx != ap->selected) continue;
                FilerEntry *e = &ap->entries[idx];
                if (strcmp(e->name, "..") == 0) continue;
                if (mc > 1) {
                    char dmsg[280];
                    snprintf(dmsg, sizeof(dmsg), "Delete: %.200s", e->name);
                    progress_set_label(dmsg);
                }
                char path[1200];
                if (!ap->is_remote) {
                    snprintf(path, sizeof(path), "%s\\%s", ap->path, e->name);
                    e->is_dir ? delete_local_recursive(path) : (void)DeleteFileA(path);
                } else {
                    snprintf(path, sizeof(path), "%s/%s", ap->path, e->name);
                    if (e->is_dir) delete_remote_recursive(path,session,sftp);
                    else { int rc; while ((rc=libssh2_sftp_unlink(sftp,path))==LIBSSH2_ERROR_EAGAIN) Sleep(10); }
                }
            }
            progress_stop();
            memset(ap->marked, 0, sizeof(ap->marked));
            pane_reload(ap, session, sftp);
            break;
        }

        case ' ': {
            if (ap->count == 0) { need_redraw = 0; break; }
            FilerEntry *e = &ap->entries[ap->selected];
            if (strcmp(e->name, "..") != 0)
                ap->marked[ap->selected] = !ap->marked[ap->selected];
            // マーク後に下へ移動
            if (ap->selected < ap->count - 1) ap->selected++;
            if (ap->selected >= ap->scroll + visible) ap->scroll++;
            break;
        }
        case 1: {  // Ctrl+A: 全ファイルマーク切り替え（.. を除く）
            int mc = pane_marked_count(ap);
            for (int i = 0; i < ap->count; i++) {
                if (strcmp(ap->entries[i].name, "..") == 0) continue;
                ap->marked[i] = (mc == 0) ? 1 : 0;
            }
            break;
        }
        default: need_redraw = 0; break;
        }
        if (need_redraw) draw_filer(panes, active, cols, rows);
    }
filer_done:
    FlushConsoleInputBuffer(g_hIn);  // 残ったマウスイベント等をシェルに持ち込まない
    libssh2_sftp_shutdown(sftp);
    DeleteCriticalSection(&g_prog.cs);
    if (use_alt) wprint(ESC "[?1049l");  // 通常シェル: 元画面を完全復元
    else         wprint(ESC "[?25h");    // vim 使用中: SIGWINCH で再描画
}

// ===== SSH スレッド ===========================================

// サーバー出力からカーソルモードと代替スクリーン使用状況を追跡
static void scan_cursor_mode(const char *buf, int n) {
    for (int i = 0; i < n - 4; i++) {
        if ((unsigned char)buf[i] != 0x1b || buf[i+1] != '[' || buf[i+2] != '?') continue;
        // ESC[?7h/l : 自動折り返し
        if (buf[i+3] == '7' && i+4 < n) {
            if (buf[i+4] == 'h') { g_autowrap_off = 0; continue; }
            if (buf[i+4] == 'l') { g_autowrap_off = 1; continue; }
        }
        if (i + 7 >= n) continue;
        // ESC[?1049h/l : 代替スクリーン（新）
        if (buf[i+3]=='1' && buf[i+4]=='0' && buf[i+5]=='4' && buf[i+6]=='9') {
            if (buf[i+7]=='h') { g_in_alt_screen=1; continue; }
            if (buf[i+7]=='l') { g_in_alt_screen=0; g_cursor_needs_reset=1; continue; }
        }
        // ESC[?47h/l : 代替スクリーン（旧 vi 等）
        if (buf[i+3]=='0' && buf[i+4]=='0' && buf[i+5]=='4' && buf[i+6]=='7') {
            if (buf[i+7]=='h') { g_in_alt_screen=1; continue; }
            if (buf[i+7]=='l') { g_in_alt_screen=0; g_cursor_needs_reset=1; continue; }
        }
    }
}

static void send_pty_size(LIBSSH2_CHANNEL*, int, int);  // forward

DWORD WINAPI recv_thread(LPVOID arg) {
    RecvArgs *a = arg;
    LIBSSH2_CHANNEL *ch = a->ch;
    char host[256]; safe_copy(host, sizeof(host), a->host);
    free(a);
    char buf[4096]; int n;
    while (g_running && !libssh2_channel_eof(ch)) {
        if (g_filer_active) {
            SetEvent(g_recv_paused);
            while (g_filer_active) Sleep(50);
            ResetEvent(g_recv_paused);
            continue;
        }
        EnterCriticalSection(&g_ssh_cs);
        n = libssh2_channel_read(ch, buf, sizeof(buf));
        LeaveCriticalSection(&g_ssh_cs);
        if (n > 0) {
            scan_cursor_mode(buf, n);
            DWORD w; WriteConsoleA(g_hOut, buf, n, &w, NULL);
            // vim 等の終了後にカーソルをデフォルト（点滅）に戻す
            if (g_cursor_needs_reset) {
                g_cursor_needs_reset = 0;
                g_autowrap_off = 0;
                // vim 等の終了後にカーソル形状・点滅・自動折り返しをデフォルトに戻す
                WriteConsoleA(g_hOut, "\x1b[0 q\x1b[?7h", 10, &w, NULL);
            }
            // 代替スクリーン外で折り返しが無効のままになっていたら強制回復
            if (!g_in_alt_screen && g_autowrap_off) {
                g_autowrap_off = 0;
                WriteConsoleA(g_hOut, "\x1b[?7h", 5, &w, NULL);
            }
        } else if (n == LIBSSH2_ERROR_EAGAIN) Sleep(10);
        else break;
    }
    g_running = 0;
    (void)host;  // 終了メッセージは do_ssh() がスレッド終了後にまとめて表示する
    return 0;
}

// リサイズポーリング + keepalive スレッド（200ms）
DWORD WINAPI resize_thread(LPVOID arg) {
    ResizeArgs *ra = arg;
    LIBSSH2_CHANNEL *ch      = ra->ch;
    LIBSSH2_SESSION *session = ra->session;
    int keepalive            = ra->keepalive;
    free(ra);
    int pc = 0, pr = 0;
    get_console_size(&pc, &pr);
    if (keepalive > 0)
        libssh2_keepalive_config(session, 0, (unsigned)keepalive);
    while (g_running) {
        Sleep(200);
        if (g_filer_active) continue;
        int c, r; get_console_size(&c, &r);
        if (c != pc || r != pr) { pc = c; pr = r; send_pty_size(ch, c, r); }
        if (keepalive > 0) {
            int next_sec = 0;
            EnterCriticalSection(&g_ssh_cs);
            libssh2_keepalive_send(session, &next_sec);
            LeaveCriticalSection(&g_ssh_cs);
        }
    }
    return 0;
}

DWORD WINAPI send_thread(LPVOID arg) {
    LIBSSH2_CHANNEL *ch = arg;
    // ReadFile（ANSI 読み取り）は入力 CP=65001 のとき conhost が非 ASCII を NUL に
    // 化かすため、ReadConsoleW で UTF-16 のまま受けて自前で UTF-8 化する。
    wchar_t wbuf[256]; wchar_t hi_surr = 0;
    char buf[256 * 3 + 4]; DWORD nread, wread;
    while (g_running) {
        if (!ReadConsoleW(g_hIn, wbuf, sizeof(wbuf)/sizeof(wbuf[0]), &wread, NULL) || wread == 0) {
            if (g_running) continue;
            break;
        }
        nread = (DWORD)utf16_to_utf8(wbuf, (int)wread, buf, &hi_surr);
        if (nread == 0) continue;  // 上位サロゲートのみ受信 → 次の読み取りを待つ
        // ファイラーホットキー（VT シーケンスで比較）
        if ((int)nread == g_filer_seq_len &&
            memcmp(buf, g_filer_seq, g_filer_seq_len) == 0) {
            g_filer_active = 1;
            SetEvent(g_filer_event);
            WaitForSingleObject(g_filer_done, INFINITE);
            continue;
        }
        EnterCriticalSection(&g_ssh_cs);
        int sent = 0, rc;
        while (sent < (int)nread) {
            while ((rc = libssh2_channel_write(ch, buf+sent, nread-sent))
                   == LIBSSH2_ERROR_EAGAIN) Sleep(10);
            if (rc < 0) { LeaveCriticalSection(&g_ssh_cs); g_running = 0; return 0; }
            sent += rc;
        }
        LeaveCriticalSection(&g_ssh_cs);
    }
    g_running = 0; return 0;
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
// PTY サイズを送って SIGWINCH を発生させる
static void send_pty_size(LIBSSH2_CHANNEL *channel, int cols, int rows) {
    EnterCriticalSection(&g_ssh_cs);
    while (libssh2_channel_request_pty_size(channel, cols, rows)
           == LIBSSH2_ERROR_EAGAIN) Sleep(10);
    LeaveCriticalSection(&g_ssh_cs);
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
    libssh2_session_set_blocking(session, 0);

    int rc, disconnected = 0;
    while ((rc = libssh2_session_handshake(session, (libssh2_socket_t)sock))
           == LIBSSH2_ERROR_EAGAIN) Sleep(10);
    if (rc) { wprint(C_ERR " Handshake failed.\r\n" RESET); Sleep(1500); goto fail_session; }

    // まず "none" 認証を試す（パスワード不要なサーバーならここで認証完了）
    char *methods;
    while (!(methods = libssh2_userauth_list(session, c->user, (unsigned int)strlen(c->user)))
           && libssh2_session_last_errno(session) == LIBSSH2_ERROR_EAGAIN) Sleep(10);

    if (libssh2_userauth_authenticated(session)) {
        rc = 0;
    } else if (c->auth_type == AUTH_PUBKEY) {
        while ((rc = libssh2_userauth_publickey_fromfile(
                    session, c->user, NULL, c->keyfile,
                    c->passphrase[0] ? c->passphrase : NULL))
               == LIBSSH2_ERROR_EAGAIN) Sleep(10);
    } else {
        // 未保存ならまず空パスワードを試し、失敗したときだけその場で入力
        while ((rc = libssh2_userauth_password(session, c->user, c->pass))
               == LIBSSH2_ERROR_EAGAIN) Sleep(10);
        if (rc && !c->pass[0]) {
            char prompt[320];
            snprintf(prompt, sizeof(prompt), " %s@%s's password: ", c->user, c->host);
            readline_field(prompt, c->pass, sizeof(c->pass), 1);
            while ((rc = libssh2_userauth_password(session, c->user, c->pass))
                   == LIBSSH2_ERROR_EAGAIN) Sleep(10);
        }
    }
    if (rc) { wprint(C_ERR " Authentication failed.\r\n" RESET); Sleep(1500); goto fail_session; }

    LIBSSH2_CHANNEL *channel = NULL;
    while (!(channel = libssh2_channel_open_session(session))) {
        if (libssh2_session_last_error(session, NULL, NULL, 0) != LIBSSH2_ERROR_EAGAIN)
            goto fail_session;
        Sleep(10);
    }

    int cols, rows; get_console_size(&cols, &rows);
    while ((rc = libssh2_channel_request_pty_ex(channel, "xterm-256color", 14,
            NULL, 0, cols, rows, 0, 0)) == LIBSSH2_ERROR_EAGAIN) Sleep(10);
    if (rc) goto fail_channel;
    while ((rc = libssh2_channel_shell(channel)) == LIBSSH2_ERROR_EAGAIN) Sleep(10);
    if (rc) goto fail_channel;

    InitializeCriticalSection(&g_ssh_cs);
    g_filer_event = CreateEvent(NULL, TRUE,  FALSE, NULL);
    g_filer_done  = CreateEvent(NULL, FALSE, FALSE, NULL);
    g_recv_paused = CreateEvent(NULL, TRUE,  FALSE, NULL);

    g_running = 1;
    g_in_alt_screen = 0;
    g_autowrap_off  = 0;
    wprint(ESC "[?7h");  // 接続開始時に自動折り返しを明示的に有効化
    console_raw();

    HANDLE threads[3];
    RecvArgs *ra = malloc(sizeof(RecvArgs));
    ra->ch = channel; safe_copy(ra->host, sizeof(ra->host), c->host);
    ResizeArgs *rza = malloc(sizeof(ResizeArgs));
    rza->ch = channel; rza->session = session; rza->keepalive = c->keepalive;
    threads[0] = CreateThread(NULL, 0, recv_thread,   ra,      0, NULL);
    threads[1] = CreateThread(NULL, 0, send_thread,   channel, 0, NULL);
    threads[2] = CreateThread(NULL, 0, resize_thread, rza,     0, NULL);

    while (1) {
        HANDLE handles[3] = {threads[0], threads[1], g_filer_event};
        if (WaitForMultipleObjects(3, handles, FALSE, INFINITE) != WAIT_OBJECT_0 + 2) break;

        WaitForSingleObject(g_recv_paused, 500);
        console_unraw();
        // ENABLE_MOUSE_INPUT: ファイラーでマウス操作を受ける
        // ENABLE_EXTENDED_FLAGS かつ QUICK_EDIT なし: 簡易編集（クリックで範囲選択）を止めてクリックをアプリへ
        SetConsoleMode(g_hIn, ENABLE_PROCESSED_INPUT | ENABLE_EXTENDED_FLAGS |
                              ENABLE_WINDOW_INPUT | ENABLE_MOUSE_INPUT);
        run_filer(session, c);
        g_filer_active = 0;
        g_in_alt_screen = 0;  // 再描画後はリセット（SIGWINCH でリモートが再設定する）
        // vim 等に再描画させる: +1 してすぐ戻すことで SIGWINCH を 2 回送る
        get_console_size(&cols, &rows);
        send_pty_size(channel, cols, rows + 1);
        Sleep(80);
        send_pty_size(channel, cols, rows);
        ResetEvent(g_filer_event);
        console_raw();
        SetEvent(g_filer_done);
    }

    g_running = 0;
    CancelIoEx(g_hIn, NULL);  // send_thread の ReadConsoleW を解除
    WaitForSingleObject(threads[0], 3000);
    WaitForSingleObject(threads[1], 3000);
    WaitForSingleObject(threads[2], 1000);
    CloseHandle(threads[0]); CloseHandle(threads[1]); CloseHandle(threads[2]);
    CloseHandle(g_filer_event); CloseHandle(g_filer_done); CloseHandle(g_recv_paused);
    DeleteCriticalSection(&g_ssh_cs);
    // リモートが代替スクリーンのまま切れた場合（vim 中の切断等）は元画面に戻す
    if (g_in_alt_screen) { wprint(ESC "[?1049l"); g_in_alt_screen = 0; }
    // 属性・カーソル形状・表示・自動折り返しをデフォルトに戻す
    wprint(RESET ESC "[0 q" ESC "[?25h" ESC "[?7h");
    console_unraw();
    disconnected = 1;

fail_channel:
    libssh2_channel_send_eof(channel);
    libssh2_channel_wait_closed(channel);
    libssh2_channel_free(channel);
fail_session:
    libssh2_session_disconnect(session, "Normal Shutdown");
    libssh2_session_free(session);
    closesocket(sock);
    if (disconnected) {
        // sshftp に制御が戻った（＝終了した）ことが一目で分かるよう色付きで表示
        wprintf2("\r\n" C_YEL "[sshftp] Connection to %s@%s:%d closed." RESET "\r\n"
                 C_YEL "[sshftp] Exited." RESET "\r\n",
                 c->user, c->host, c->port);
    }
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
