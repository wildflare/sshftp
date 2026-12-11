// util.c - 文字列・UTF-8・画面出力・コンソールモード・キー入力・入力欄の編集・確認ダイアログ
#include "sshftp.h"

HANDLE g_hIn  = INVALID_HANDLE_VALUE;
HANDLE g_hOut = INVALID_HANDLE_VALUE;
static DWORD g_orig_in_mode  = 0;   // 起動時のコンソールモード（終了時に戻す）
static DWORD g_orig_out_mode = 0;

// ===== 文字列ユーティリティ ===================================
void safe_copy(char *dst, size_t dstsz, const char *src) {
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
int utf8_next(const char *s, unsigned *cp) {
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
int utf8_next_lower(const char *s, unsigned *cp) {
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
int utf16_to_utf8(const wchar_t *w, int n, char *out, wchar_t *hi) {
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


// ===== TUI 出力ヘルパー =======================================
// 画面全体を描き直すときは out_begin() 〜 out_end() の間の出力をまとめて 1 回で書く
// （WriteConsole の呼び出し回数を減らしてちらつきと遅さを抑える）。
// バッファするのは out_begin() したスレッドの出力だけ（進捗スピナーのスレッドは素通し）
static char  g_obuf[1 << 17];
static int   g_olen = 0;
static DWORD g_otid = 0;
static void out_flush(void) {
    if (g_olen > 0) { DWORD w; WriteConsoleA(g_hOut, g_obuf, (DWORD)g_olen, &w, NULL); g_olen = 0; }
}
void out_begin(void) { g_otid = GetCurrentThreadId(); }
void out_end(void)   { out_flush(); g_otid = 0; }

void wprint_n(const char *s, size_t n) {
    if (g_otid && g_otid == GetCurrentThreadId() && n <= sizeof(g_obuf)) {
        // 文字列は丸ごと入れる（UTF-8 の途中で WriteConsole を分けない）
        if (g_olen + n > sizeof(g_obuf)) out_flush();
        memcpy(g_obuf + g_olen, s, n); g_olen += (int)n;
        return;
    }
    DWORD w; WriteConsoleA(g_hOut, s, (DWORD)n, &w, NULL);
}
void wprint(const char *s) { wprint_n(s, strlen(s)); }
void wprintf2(const char *fmt, ...) {
    char buf[2048]; va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    wprint(buf);
}
void move_xy(int r, int c) { wprintf2(ESC "[%d;%dH", r, c); }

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
void put_spaces(int n) { put_repeat(' ', n); }
void put_dashes(int n) { put_repeat('-', n); }

void get_console_size(int *cols, int *rows) {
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
void tui_restore(void) {
    if (g_hIn  != INVALID_HANDLE_VALUE) SetConsoleMode(g_hIn,  g_orig_in_mode);
    if (g_hOut != INVALID_HANDLE_VALUE) SetConsoleMode(g_hOut, g_orig_out_mode);
}
// キー入力だけ受ける（マウスなし・簡易編集なし）
void plain_input_mode(void) {
    SetConsoleMode(g_hIn, ENABLE_PROCESSED_INPUT | ENABLE_EXTENDED_FLAGS);
}
// マウスとリサイズ通知も受ける（マネージャー・編集画面・ファイラー）。
// ENABLE_EXTENDED_FLAGS 付きで ENABLE_QUICK_EDIT_MODE を外すので、クリックが範囲選択に取られない
void mouse_input_mode(void) {
    SetConsoleMode(g_hIn, ENABLE_PROCESSED_INPUT | ENABLE_EXTENDED_FLAGS |
                          ENABLE_WINDOW_INPUT | ENABLE_MOUSE_INPUT);
}

void tui_init(void) {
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
void console_raw(void) {
    GetConsoleMode(g_hIn,  &g_raw_in);
    GetConsoleMode(g_hOut, &g_raw_out);
    // VTI: キーボード・マウスを VT シーケンスとして ReadFile に流す
    SetConsoleMode(g_hIn,  ENABLE_VIRTUAL_TERMINAL_INPUT);
    SetConsoleMode(g_hOut, ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    // SetConsoleMode が Windows Terminal の VT 状態をリセットして
    // auto-wrap が OFF になることがあるため明示的に ON にする
    wprint(ESC "[?7h");
}
void console_unraw(void) {
    SetConsoleMode(g_hIn,  g_raw_in);
    SetConsoleMode(g_hOut, g_raw_out);
}

// ===== UTF-8 表示幅対応 =======================================
int utf8_display_width(unsigned cp) {
    if ((cp >= 0x1100 && cp <= 0x115F) || cp == 0x2329 || cp == 0x232A ||
        (cp >= 0x2E80 && cp <= 0xA4CF) || (cp >= 0xAC00 && cp <= 0xD7FF) ||
        (cp >= 0xF900 && cp <= 0xFAFF) || (cp >= 0xFE10 && cp <= 0xFE6F) ||
        (cp >= 0xFF01 && cp <= 0xFF60) || (cp >= 0xFFE0 && cp <= 0xFFE6))
        return 2;
    return 1;
}

// UTF-8 文字列の先頭 n バイトの表示幅（全角=2）
int utf8_width_n(const char *s, size_t n) {
    int w = 0;
    for (size_t i = 0; i < n && s[i]; ) {
        unsigned cp;
        i += utf8_next(s + i, &cp);
        w += utf8_display_width(cp);
    }
    return w;
}
int utf8_str_width(const char *s) { return utf8_width_n(s, (size_t)-1); }

// s をちょうど width 桁で出す（はみ出す文字は出さず、足りない分は空白で埋める）
void wprint_w(const char *s, int width) {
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
void draw_title_bar(int cols, const char *left, const char *right) {
    int lw = utf8_str_width(left), rw = utf8_str_width(right);
    move_xy(1, 1);
    wprint(C_BAR);
    if (lw + rw <= cols) { wprint(left); put_spaces(cols - lw - rw); wprint(right); }
    else wprint_w(left, cols);
    wprint(RESET ESC "[K");
}

// 区切り線（薄い色で 1 行ぶん）
void draw_rule(int row, int cols) {
    move_xy(row, 1);
    wprint(C_DIM); put_dashes(cols); wprint(RESET);
}

// ===== キー入力 ===============================================
unsigned g_key_wch;
int      g_key_raw;
MouseEv  g_mouse;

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
int read_key(void) {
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
int help_key_at(const char *s, const HelpKey *map, int nmap, int x) {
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
int line_edit(char *buf, size_t sz, size_t *cur, int key) {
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
void read_password(const char *prompt, char *out, size_t outsz) {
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

// ===== 確認ダイアログ =========================================
// 画面中央に枠付きのモーダルを重ねて、ボタン（fd 風 "[Y]es" "[N]o" など）から 1 つ選ばせ、そのキーを返す。
// keys[i]（小文字。大文字・全角も可）かボタンのクリックで選ぶ。Enter は選択中のボタン（初期は def）、
// ESC・q・右クリック・リサイズは cancel。←→ / Tab / h l でボタンを移る。
// 枠は ASCII（罫線文字は East Asian Ambiguous で幅が端末依存のため）。
// 閉じた後の画面は呼び出し側で描き直すこと。
int choose_dialog(int cols, int rows, const char *color, const char *title,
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
int confirm_dialog(int cols, int rows, const char *color,
                          const char *title, const char **lines, int nlines) {
    static const char *const labels[] = { "[Y]es", "[N]o" };
    static const int keys[] = { 'y', 'n' };
    return choose_dialog(cols, rows, color, title, lines, nlines, labels, keys, 2, 'n', 'n') == 'y';
}
