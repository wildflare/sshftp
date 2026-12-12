// sshftp.h - 各 .c で共有する定数・型・グローバル変数・関数の宣言
//
//   main.c        main()・--filer-key の解釈
//   util.c        文字列・UTF-8・画面出力・コンソールモード・キー入力・入力欄の編集・確認ダイアログ
//   manager.c     接続先の保存・読み込みと接続先マネージャー
//   editor.c      接続先の編集フォーム
//   sftp_fs.c     ローカル / リモート（SFTP）のファイル操作・一覧の読み込み・転送
//   filer_view.c  ファイラーのペインの状態と描画・ヘルプ画面
//   filer.c       ファイラーのコマンド・検索・メインループ・進捗表示
//   ssh.c         SSH 接続・認証・送受信スレッド
#ifndef SSHFTP_H
#define SSHFTP_H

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
#define PATHBUF         1600   // フルパス用のバッファの大きさ
#define FZ_MAX          512    // FilerEntry.name の大きさ（ファジー検索の一致フラグはバイト単位）
#define SFTP_DIR_MODE \
    (LIBSSH2_SFTP_S_IRWXU | LIBSSH2_SFTP_S_IRGRP | LIBSSH2_SFTP_S_IXGRP | \
     LIBSSH2_SFTP_S_IROTH | LIBSSH2_SFTP_S_IXOTH)

// libssh2 の呼び出し call を、EAGAIN（非ブロッキングでまだ終わっていない）の間、ソケットが動くのを待って
// （ssh_wait。最大 10ms）繰り返し、結果を rc に入れる
void ssh_wait(void);
#define SSH_RETRY(rc, call) while (((rc) = (call)) == LIBSSH2_ERROR_EAGAIN) ssh_wait()
// 後片付け（close・free・disconnect）用の SSH_RETRY。相手が応えないときに終了処理で固まらないよう 3 秒で諦める
#define SSH_RETRY_CLEANUP(rc, call) \
    for (int retry_ = 0; ((rc) = (call)) == LIBSSH2_ERROR_EAGAIN && retry_ < 300; retry_++) Sleep(10)

// ===== 色・エスケープシーケンス ===============================
#define ESC     "\x1b"
#define CLEAR   ESC "[2J" ESC "[H"
#define RESET   ESC "[0m"
#define C_TITLE ESC "[1;36m"
#define C_SEL   ESC "[1;7m"
#define C_DIM   ESC "[2m"
#define C_HELP  ESC "[1;37m"              // キーガイド用（明るい白）
#define C_ERR   ESC "[1;31m"
#define C_OK    ESC "[1;32m"
#define C_YEL   ESC "[1;33m"
#define C_BAR   ESC "[1;37;44m"           // タイトルバー（青地に白）
#define C_BOLD  ESC "[1m"
// ファイラー
#define C_STBAR ESC "[0;38;5;252;48;5;236m"  // ステータスライン
#define C_NOR   ESC "[1;38;5;235;48;5;147m"  // モード表示 NOR
#define C_INS   ESC "[1;38;5;235;48;5;114m"  // モード表示 INS
#define C_MARK  ESC "[1;35m"                 // マーク（紫の *）
#define C_HIT   ESC "[1;4;33m"               // ファジー検索で一致した文字
#define C_LINK  ESC "[1;36m"                 // シンボリックリンク
#define C_EXE   ESC "[1;32m"                 // 実行ファイル
#define FL_TOP  4                            // 一覧の 1 行目（画面の行）

// ===== キー（read_key の戻り値） ==============================
// ASCII と制御文字はそのまま、それ以外は 1000 番台の独自コード
#define CTRL(c)        ((c) & 0x1F)  // Ctrl+英字の制御文字（CTRL('u') = 21）
#define KEY_BS         8             // Backspace（= Ctrl-h）
#define KEY_TAB        9
#define KEY_ENTER      13
#define KEY_ESC        27
#define KEY_UP         1001
#define KEY_DOWN       1002
#define KEY_LEFT       1003
#define KEY_RIGHT      1004
#define KEY_DEL        1008  // Delete キー（削除）
#define KEY_RESIZE     1009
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

// line_edit の戻り値
enum { LE_NONE,      // 編集キーではない
       LE_MOVED,     // カーソルが動いた（または何も起きなかった）
       LE_CHANGED,   // 中身が変わった
       LE_FULL };    // 入りきらないので入れなかった

// ===== 型 =====================================================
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

// マウスイベント（read_key が KEY_MOUSE を返したときに有効）
// 入力モードに ENABLE_MOUSE_INPUT がある間だけ届く（マネージャー・ファイラー中のみ有効化）
typedef struct {
    int x, y;    // 画面座標（1 始まり、move_xy と同じ）
    int button;  // 1=左, 2=右, 3=中, 0=なし（ホイール）
    int dbl;     // 左ダブルクリック（同じセルを GetDoubleClickTime 内に 2 回）
    int wheel;   // +1=上, -1=下, 0=なし
} MouseEv;

// ヘルプバーの項目 "tok:Label" とそのキー（help_key_at 用）
typedef struct { const char *tok; int key; } HelpKey;

typedef struct {
    char     name[FZ_MAX];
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

typedef struct { int x0, x1, key; } HintHit;   // コマンド行のヒントのクリック範囲

// ファイラーの画面の状態（g_fu）
typedef struct {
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
} FilerUI;

// c / x で覚えたもの（p で貼り付け。ファイラーを閉じても残る）
typedef struct {
    int        count, cut, is_remote;
    char       dir[1024];
    FilerEntry items[FILER_MAX];
} FilerClip;

// ===== グローバル変数 =========================================
// util.c
extern HANDLE   g_hIn, g_hOut;
extern unsigned g_key_wch;    // read_key が KEY_WCHAR を返したときの文字
extern int      g_key_raw;    // 1 なら全角英数を半角に読み替えない（文字列入力中）
extern MouseEv  g_mouse;      // read_key が KEY_MOUSE を返したときのマウスイベント
// main.c（--filer-key で変わる）
extern char     g_filer_seq[8];      // シェル中のホットキーの VT シーケンス（send_thread 用）
extern int      g_filer_seq_len;
extern WORD     g_filer_vk;          // read_key 用の VK コード
extern int      g_filer_ctrl_char;   // Ctrl+英字のときの制御文字（1-26）
// ssh.c
extern volatile int g_in_alt_screen; // リモートが代替スクリーンを使っている（vim 等）
// sftp_fs.c
extern LIBSSH2_SESSION *g_ses;       // ファイラーが使う接続（run_filer が設定する）
extern LIBSSH2_SFTP    *g_sftp;
// filer_view.c
extern char      g_dir_color[40];    // フォルダの色（LS_COLORS の di= で上書き）
extern int       g_fsort;            // 0=名前 1=サイズ（大きい順） 2=更新日時（新しい順）
extern int       g_fshow_hidden;     // 隠しファイルを表示するか
extern FilerUI   g_fu;
extern FilerPane g_panes[2];         // ファイラーを閉じても場所を覚えておく（同じ接続の間）
extern FilerClip g_clip;
#define AP (&g_panes[g_fu.active])   // アクティブなペイン

// ===== 関数 ===================================================
// util.c
void safe_copy(char *dst, size_t dstsz, const char *src);
int utf8_next(const char *s, unsigned *cp);
int utf8_next_lower(const char *s, unsigned *cp);
int utf16_to_utf8(const wchar_t *w, int n, char *out, wchar_t *hi);
void out_begin(void);
void out_end(void);
void wprint_n(const char *s, size_t n);
void wprint(const char *s);
void wprintf2(const char *fmt, ...);
void move_xy(int r, int c);
void put_spaces(int n);
void put_dashes(int n);
void get_console_size(int *cols, int *rows);
void tui_restore(void);
void plain_input_mode(void);
void mouse_input_mode(void);
void tui_init(void);
void console_raw(void);
void console_unraw(void);
int utf8_display_width(unsigned cp);
int utf8_width_n(const char *s, size_t n);
int utf8_str_width(const char *s);
void wprint_w(const char *s, int width);
void draw_title_bar(int cols, const char *left, const char *right);
void draw_rule(int row, int cols);
int read_key(void);
int help_key_at(const char *s, const HelpKey *map, int nmap, int x);
int line_edit(char *buf, size_t sz, size_t *cur, int key);
void read_password(const char *prompt, char *out, size_t outsz);
int choose_dialog(int cols, int rows, const char *color, const char *title, const char **lines, int nlines, const char *const *labels, const int *keys, int nb, int def, int cancel);
int confirm_dialog(int cols, int rows, const char *color, const char *title, const char **lines, int nlines);

// manager.c
void init_config_path(void);
void load_connections(void);
Connection *run_manager(void);

// editor.c
int edit_connection(Connection *c, int is_new);

// sftp_fs.c
void fmt_size(uint64_t sz, char *out, size_t n);
void get_user_home(char *out, size_t size);
void init_local_path(char *out, size_t size);
void path_join(int remote, const char *dir, const char *name, char *out, size_t sz);
int path_parent(int remote, const char *path, char *parent, size_t psz, char *name, size_t nsz);
int ssh_again(void);
int r_realpath(const char *in, char *out, size_t sz);
int r_shell_cwd(char *out, size_t sz);
int list_local(FilerPane *p);
int list_remote(FilerPane *p);
int fs_mkdir(int remote, const char *path);
void channel_close_free(LIBSSH2_CHANNEL *ch);
void detect_dir_color(void);
extern char g_fs_err[600];           // fs_* で最初に失敗した理由（"理由 (local: パス)"）
void fs_err_clear(void);
int fs_stat(int remote, const char *path, int *is_dir);
int fs_delete(int remote, const char *path, int is_dir, int is_link);
int fs_copy(int sr, const char *src, int dr, const char *dst, int is_dir);
int fs_rename(int remote, const char *src, const char *dst);
int fs_touch(int remote, const char *path);
int path_eq(int remote, const char *a, const char *b);
int path_within(int remote, const char *child, const char *parent);
void unique_copy_name(int remote, const char *dir, const char *name, int is_dir, char *out, size_t sz);

// filer_view.c
int entry_is_parent(const FilerEntry *e);
void fmsg(int err, const char *fmt, ...);
void filer_layout(void);
FilerEntry *pane_sel(FilerPane *p);
void pane_sel_name(FilerPane *p, char *out, size_t sz);
int is_drive_list(FilerPane *p);
int pane_select_name(FilerPane *p, const char *name);
int pane_list(FilerPane *p, int keep_marks);
void pane_reload(FilerPane *p);
void pane_reapply(FilerPane *p);
int pane_cd(FilerPane *p, const char *path);
void pane_set_filter(FilerPane *p, const char *text);
void move_cursor(FilerPane *p, int delta);
void jump_cursor(FilerPane *p, int idx);
void wheel_move(FilerPane *p, int delta);
int mark_count(FilerPane *p);
void clear_marks(FilerPane *p);
void toggle_mark(FilerPane *p, int n);
void mark_all(FilerPane *p);
int pane_targets(FilerPane *p, FilerEntry **out);
void filer_draw(void);
void filer_help(void);

// filer.c
void progress_add_bytes(LONGLONG n);
void run_filer(LIBSSH2_SESSION *session, Connection *c);

// ssh.c
int do_ssh(Connection *c);

#endif
