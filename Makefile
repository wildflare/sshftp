CC      = gcc
WINDRES = windres
TARGET  = sshftp.exe
CFLAGS  = -Wall -O2
LIBS    = -Wl,-Bstatic -lssh2 -lssl -lcrypto -lz \
          -Wl,-Bdynamic -lws2_32 -lgdi32 -lcrypt32 -lbcrypt \
          -static-libgcc

$(TARGET): main.c sshftp.res.o
	$(CC) $(CFLAGS) -o $@ $^ $(LIBS)

# UTF-8 ACP のマニフェストを埋め込む
sshftp.res.o: sshftp.rc sshftp.manifest
	$(WINDRES) $< -O coff -o $@

clean:
	rm -f $(TARGET) sshftp.res.o
