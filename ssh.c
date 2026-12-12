// ssh.c - SSH 接続・認証・送受信スレッド
#include "sshftp.h"

static volatile int g_running            = 0;
static volatile int g_filer_active       = 0;
volatile int        g_in_alt_screen      = 0;
static volatile int g_cursor_needs_reset = 0;
static volatile int g_autowrap_off       = 0;  // ESC[?7l で折り返し無効中

static HANDLE g_filer_event = NULL;
static HANDLE g_filer_done  = NULL;
static HANDLE g_recv_paused = NULL;
static CRITICAL_SECTION g_ssh_cs;

// ===== SSH スレッド ===========================================
// run_shell が作るスレッドが使う接続（スレッドはすべて run_shell の中で終わりを待つ）
static LIBSSH2_SESSION *g_ssh_session;
static LIBSSH2_CHANNEL *g_ssh_channel;
static int              g_keepalive;   // keepalive 間隔（秒）。0 = 無効
static SOCKET           g_sock = INVALID_SOCKET;

// libssh2 が EAGAIN を返したとき、ソケットが読める / 書けるようになるまで待つ（最大 10ms）。
// 一律 Sleep(10) だと 1 往復ごとに 10ms 以上止まり、転送が遅くなる
void ssh_wait(void) {
    int dir = (g_ssh_session && g_sock != INVALID_SOCKET)
              ? libssh2_session_block_directions(g_ssh_session) : 0;
    if (!dir) { Sleep(1); return; }
    fd_set rf, wf;
    FD_ZERO(&rf); FD_ZERO(&wf);
    if (dir & LIBSSH2_SESSION_BLOCK_INBOUND)  FD_SET(g_sock, &rf);
    if (dir & LIBSSH2_SESSION_BLOCK_OUTBOUND) FD_SET(g_sock, &wf);
    struct timeval tv = { 0, 10000 };
    select(0, &rf, &wf, NULL, &tv);
}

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
    freeaddrinfo(res);
    if (sock != INVALID_SOCKET) {
        // Nagle を切る: SFTP の小さな要求（読み出し依頼など）が溜め置かれず、すぐ出る。
        // 受信バッファは触らない（Windows の自動調整に任せる。固定すると調整が止まる）
        int one = 1;
        setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    }
    return sock;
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

int do_ssh(Connection *c) {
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
    g_ssh_session = session;   // ssh_wait() が使う
    g_sock = sock;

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
    g_ssh_session = NULL;
    g_sock = INVALID_SOCKET;
    closesocket(sock);
    if (err) return -1;
    // sshftp に制御が戻った（＝終了した）ことが一目で分かるよう色付きで表示
    wprintf2("\r\n" C_YEL "[sshftp] Connection to %s@%s:%d closed." RESET "\r\n"
             C_YEL "[sshftp] Exited." RESET "\r\n",
             c->user, c->host, c->port);
    return 0;
}
