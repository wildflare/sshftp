// sftp_fs.c - ローカル / リモート（SFTP）のファイル操作・一覧の読み込み・転送
#include "sshftp.h"

// ===== 接続・共通 =============================================
LIBSSH2_SESSION *g_ses;    // ファイラーが使う接続（run_filer が設定する）
LIBSSH2_SFTP    *g_sftp;

// 1.2K / 3.4M / 5.6G / 789B
void fmt_size(uint64_t sz, char *out, size_t n) {
    if      (sz >= (uint64_t)1 << 30) snprintf(out, n, "%.1fG", sz / (double)(1<<30));
    else if (sz >= (uint64_t)1 << 20) snprintf(out, n, "%.1fM", sz / (double)(1<<20));
    else if (sz >= (uint64_t)1 << 10) snprintf(out, n, "%.1fK", sz / (double)(1<<10));
    else                              snprintf(out, n, "%lluB",  (unsigned long long)sz);
}

// %USERPROFILE%（取れなければ C:\）
void get_user_home(char *out, size_t size) {
    DWORD n = GetEnvironmentVariableA("USERPROFILE", out, (DWORD)size);
    if (n == 0 || n >= size) safe_copy(out, size, "C:\\");
}

// ローカルペインの初期ディレクトリ: カレントディレクトリ。
// 取れないときと Windows ディレクトリ配下（System32 等）のときは %USERPROFILE%
// （ショートカット・管理者 PowerShell から起動すると System32 になるため）
void init_local_path(char *out, size_t size) {
    char cwd[MAX_PATH] = "", windir[MAX_PATH] = "";
    DWORD n = GetCurrentDirectoryA(sizeof(cwd), cwd);
    UINT w = GetWindowsDirectoryA(windir, sizeof(windir));
    if (n == 0 || n >= sizeof(cwd) || (w > 0 && _strnicmp(cwd, windir, w) == 0))
        get_user_home(out, size);
    else
        safe_copy(out, size, cwd);
}

// ===== パス ===================================================
// dir にパス区切りで name をつないだものを out に入れる
void path_join(int remote, const char *dir, const char *name, char *out, size_t sz) {
    size_t l = strlen(dir);
    char sep = remote ? '/' : '\\';
    if (!remote && l == 0) snprintf(out, sz, "%s\\", name);              // ドライブ一覧 → "C:\"
    else if (l && dir[l-1] == sep) snprintf(out, sz, "%s%s", dir, name);
    else snprintf(out, sz, "%s%c%s", dir, sep, name);
}

// path の親フォルダを parent に、path の最後の要素（親から見た名前）を name に入れる。
// 親がなければ 0（リモートの "/"・ローカルのドライブ一覧 ""）。
// ローカルのドライブルート "C:\" の親はドライブ一覧 ""（name は "C:"）
int path_parent(int remote, const char *path, char *parent, size_t psz, char *name, size_t nsz) {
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
int ssh_again(void) { return libssh2_session_last_errno(g_ses) == LIBSSH2_ERROR_EAGAIN; }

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
int r_realpath(const char *in, char *out, size_t sz) {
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
int list_local(FilerPane *p) {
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
int list_remote(FilerPane *p) {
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

// ===== ファイル転送・コピー・削除 ===============================
// どれも 0 で成功、-1 で失敗。remote / sr / dr はそのパスがリモート側か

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

int fs_mkdir(int remote, const char *path) {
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

// ===== LS_COLORS からフォルダ色を取得 ========================
// チャネルを閉じて解放する。非ブロッキングなので EAGAIN の間は呼び直す（そうしないと解放されずに残る）。
// close は相手の CLOSE を待つ（SSH では CLOSE には必ず CLOSE が返る。応えなければ 3 秒で諦める）
void channel_close_free(LIBSSH2_CHANNEL *ch) {
    int rc;
    SSH_RETRY_CLEANUP(rc, libssh2_channel_close(ch));
    SSH_RETRY_CLEANUP(rc, libssh2_channel_free(ch));
}

void detect_dir_color(void) {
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

// ---- ファイル操作の下請け（ローカル・リモート共通） ----------
// あれば 1（is_dir にフォルダかどうか）
int fs_stat(int remote, const char *path, int *is_dir) {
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
int fs_delete(int remote, const char *path, int is_dir, int is_link) {
    if (is_dir && !is_link) return delete_tree(remote, path);
    if (remote) return r_unlink(path) == 0 ? 0 : -1;
    if (is_dir) return RemoveDirectoryA(path) ? 0 : -1;   // フォルダへのリンク
    return local_unlink(path);
}

// コピー（4 方向: ローカル/リモート → ローカル/リモート）
int fs_copy(int sr, const char *src, int dr, const char *dst, int is_dir) {
    return is_dir ? copy_tree(sr, src, dr, dst) : copy_file(sr, src, dr, dst);
}

int fs_rename(int remote, const char *src, const char *dst) {
    if (remote) return r_rename(src, dst) == 0 ? 0 : -1;
    return MoveFileExA(src, dst, MOVEFILE_COPY_ALLOWED) ? 0 : -1;
}

// 空のファイルを作る（あれば失敗）
int fs_touch(int remote, const char *path) {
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

int path_eq(int remote, const char *a, const char *b) {
    return remote ? strcmp(a, b) == 0 : _stricmp(a, b) == 0;
}
// child が parent 自身かその下か
int path_within(int remote, const char *child, const char *parent) {
    size_t n = strlen(parent);
    if ((remote ? strncmp(child, parent, n) : _strnicmp(child, parent, n)) != 0) return 0;
    return child[n] == '\0' || child[n] == (remote ? '/' : '\\');
}

// 同じフォルダへのコピー用の名前: main.c → main_copy.c → main_copy2.c ...
void unique_copy_name(int remote, const char *dir, const char *name, int is_dir,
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
