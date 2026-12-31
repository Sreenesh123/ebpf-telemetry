#include "http_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

struct http_exporter {
    int listen_fd;
    uint16_t port;
    pthread_t thread;
    pthread_mutex_t lock;
    struct metrics_snapshot snapshot;
    volatile bool running;
};

static void send_response(int client_fd,
                          const char *status,
                          const char *content_type,
                          const char *body,
                          size_t body_len)
{
    char header[512];
    int hlen = snprintf(
        header, sizeof(header),
        "HTTP/1.1 %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n",
        status, content_type, body_len
    );
    if (hlen <= 0 || (size_t)hlen >= sizeof(header))
        return;

    size_t sent = 0;
    while (sent < (size_t)hlen) {
        ssize_t w = send(client_fd, header + sent, (size_t)hlen - sent, MSG_NOSIGNAL);
        if (w <= 0)
            return;
        sent += (size_t)w;
    }

    sent = 0;
    while (sent < body_len) {
        ssize_t w = send(client_fd, body + sent, body_len - sent, MSG_NOSIGNAL);
        if (w <= 0)
            return;
        sent += (size_t)w;
    }
}

static void handle_client(struct http_exporter *exp, int client_fd)
{
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char req[1024];
    ssize_t n = recv(client_fd, req, sizeof(req) - 1, 0);
    if (n <= 0)
        return;
    req[n] = '\0';

    if (strncmp(req, "GET /metrics", 12) == 0 && (req[12] == ' ' || req[12] == '?')) {
        struct metrics_snapshot copy;
        pthread_mutex_lock(&exp->lock);
        copy = exp->snapshot;
        pthread_mutex_unlock(&exp->lock);

        char body[8192];
        int blen = metrics_format_prometheus(&copy, body, sizeof(body));
        if (blen < 0) {
            const char *err = "metrics buffer overflow\n";
            send_response(client_fd, "500 Internal Server Error", "text/plain", err, strlen(err));
            return;
        }
        send_response(client_fd, "200 OK", "text/plain; version=0.0.4", body, (size_t)blen);
    } else if (strncmp(req, "GET /healthz", 12) == 0 && (req[12] == ' ' || req[12] == '?')) {
        const char *ok = "ok\n";
        send_response(client_fd, "200 OK", "text/plain", ok, strlen(ok));
    } else {
        const char *nf = "not found\n";
        send_response(client_fd, "404 Not Found", "text/plain", nf, strlen(nf));
    }
}

static void *exporter_loop(void *arg)
{
    struct http_exporter *exp = arg;
    while (exp->running) {
        int client_fd = accept(exp->listen_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            break;
        }
        handle_client(exp, client_fd);
        close(client_fd);
    }
    return NULL;
}

struct http_exporter *http_exporter_start(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return NULL;

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_ANY),
        .sin_port = htons(port),
    };
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return NULL;
    }
    if (listen(fd, 16) < 0) {
        close(fd);
        return NULL;
    }

    struct http_exporter *exp = calloc(1, sizeof(*exp));
    if (!exp) {
        close(fd);
        return NULL;
    }
    exp->listen_fd = fd;
    exp->port = port;
    exp->running = true;
    pthread_mutex_init(&exp->lock, NULL);

    if (pthread_create(&exp->thread, NULL, exporter_loop, exp) != 0) {
        pthread_mutex_destroy(&exp->lock);
        close(fd);
        free(exp);
        return NULL;
    }
    return exp;
}

void http_exporter_update(struct http_exporter *exp, const struct metrics_snapshot *snap)
{
    if (!exp || !snap)
        return;
    pthread_mutex_lock(&exp->lock);
    exp->snapshot = *snap;
    pthread_mutex_unlock(&exp->lock);
}

void http_exporter_stop(struct http_exporter *exp)
{
    if (!exp)
        return;
    exp->running = false;
    shutdown(exp->listen_fd, SHUT_RDWR);
    close(exp->listen_fd);
    pthread_join(exp->thread, NULL);
    pthread_mutex_destroy(&exp->lock);
    free(exp);
}
