CC      = gcc
WINDRES = windres
TARGET  = sshftp.exe
CFLAGS  = -Wall -O2
LIBS    = -Wl,-Bstatic -lssh2 -lssl -lcrypto -lz \
          -Wl,-Bdynamic -lws2_32 -lgdi32 -lcrypt32 -lbcrypt -lshell32 -lole32 \
          -static-libgcc
SRCS    = main.c util.c manager.c editor.c sftp_fs.c filer_view.c filer.c ssh.c
OBJS    = $(SRCS:.c=.o)

$(TARGET): $(OBJS) sshftp.res.o
	$(CC) $(CFLAGS) -o $@ $^ $(LIBS)

# どのソースも sshftp.h を読むので、ヘッダーが変わったら全部作り直す
%.o: %.c sshftp.h
	$(CC) $(CFLAGS) -c -o $@ $<

# UTF-8 ACP のマニフェストを埋め込む
sshftp.res.o: sshftp.rc sshftp.manifest
	$(WINDRES) $< -O coff -o $@

clean:
	rm -f $(TARGET) $(OBJS) sshftp.res.o
