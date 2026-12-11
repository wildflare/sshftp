// main.c - sshftp: SSH クライアント + SFTP ファイラー（MinGW64 / libssh2）。main() と --filer-key の解釈
#include "sshftp.h"

char g_filer_seq[8] = "\x1b[24~";  // F12 デフォルト（send_thread 用 VT シーケンス）
int  g_filer_seq_len = 5;
WORD g_filer_vk  = VK_F12;          // read_key 用 VK コード
int  g_filer_ctrl_char = 0;         // Ctrl+key の場合の制御文字（1-26）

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
