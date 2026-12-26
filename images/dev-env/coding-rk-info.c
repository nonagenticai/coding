// coding-rk-info — minimal RootlessKit API info server for the kata dev container (U35).
//
// Docker v26.1.5's daemon.fillRootlessVersion() dereferences rlInfo.NetworkDriver without a nil
// check; RootlessKit reports `networkDriver: null` when it runs with `--net=host`, so GET /version
// (called by `docker compose` and buildx) panics the daemon. The kata guest has no
// /dev/net/tun and no device-node creation, so a tap-based RootlessKit network driver cannot run
// and the dev container uses `--net=host`. This helper answers the RootlessKit API socket with
// `networkDriver: {"driver":"host"}` (the real driver) so the daemon's version probe succeeds.
// It takes the socket path as its only argument; the dockerd-rootless.sh wrapper starts it on a
// dedicated ROOTLESSKIT_STATE_DIR before exec'ing dockerd.
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define REQUEST_MAX 2048

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--version") == 0) {
        puts("coding-rk-info 1");
        return 0;
    }
    if (argc < 2) {
        fprintf(stderr, "usage: coding-rk-info <api.sock>\n");
        return 2;
    }
    const char *path = argv[1];
    signal(SIGPIPE, SIG_IGN);
    (void)unlink(path);
    int listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("coding-rk-info: socket");
        return 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        fprintf(stderr, "coding-rk-info: socket path too long\n");
        return 1;
    }
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        perror("coding-rk-info: bind");
        return 1;
    }
    if (chmod(path, 0600) != 0) {
        perror("coding-rk-info: chmod");
        return 1;
    }
    if (listen(listen_fd, 16) != 0) {
        perror("coding-rk-info: listen");
        return 1;
    }
    const char *body =
        "{\"apiVersion\":\"1.0.0\",\"version\":\"2.0.2\",\"stateDir\":\"/tmp/run/dockerd-rootless\","
        "\"childPID\":0,\"networkDriver\":{\"driver\":\"host\"}}";
    char response[1024];
    int response_len = snprintf(
        response, sizeof response,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
        "Connection: close\r\n\r\n%s",
        strlen(body), body);
    for (;;) {
        int client = accept(listen_fd, NULL, NULL);
        if (client < 0) {
            continue;
        }
        char request[REQUEST_MAX];
        (void)read(client, request, sizeof request);
        size_t written = 0;
        while (written < (size_t)response_len) {
            ssize_t sent = write(client, response + written, (size_t)response_len - written);
            if (sent <= 0) {
                break;
            }
            written += (size_t)sent;
        }
        close(client);
    }
}
