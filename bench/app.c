/* The application behind the servers: 1 KB of JSON, 8 KB of JSON for /api/, and 20 events, 5 ms apart, for a POST.
   One process, one connection table, nothing allocated for a request. usage: app PORT */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#define MOST 20000
#define EVENTS 20
#define GAP 5000000L
static struct { char in[8192]; int n, left; unsigned turn; } at[MOST];
static struct { long due; int fd; unsigned turn; } wait[1 << 17];
static unsigned first, last;
static char small[2048], event[512], begin[1024], end[600];
static char list[9000]; static int list_n;
static int small_n, event_n, begin_n, end_n;
static long now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000L + t.tv_nsec; }
static void later(int fd) { unsigned k = last++ & 0x1ffff; wait[k].due = now() + GAP; wait[k].fd = fd; wait[k].turn = at[fd].turn; }
static void put(int fd, const char *b, int n) { if (send(fd, b, n, MSG_NOSIGNAL) != n) { at[fd].turn++; at[fd].left = 0; } }
int main(int c, char **v) {
    char body[1025]; memset(body, 'a', 1024); body[1024] = 0; memcpy(body, "{\"object\":\"list\",\"data\":\"", 25); memcpy(body + 1022, "\"}", 2);
    small_n = sprintf(small, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n%s", body);
    /* A list with many fields that repeat. */
    static char rows[8300]; int m = sprintf(rows, "{\"data\":[");
    for (unsigned k = 0, x = 7; m < 8000; k++) { x = x * 1103515245 + 12345; m += sprintf(rows + m, "%s{\"id\":\"row_%08x\",\"name\":\"team-%u\",\"owner\":\"user%u@example.com\",\"created\":\"2026-11-%02uT%02u:10:00Z\",\"limit\":%u,\"enabled\":%s}", k ? "," : "", x, k, x >> 20 & 63, 1 + (x >> 9) % 28, (x >> 17) % 24, (x >> 13) % 5000, x >> 24 & 1 ? "true" : "false"); }
    m += sprintf(rows + m, "]}");
    list_n = sprintf(list, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", m, rows);
    char data[300]; int d = sprintf(data, "data: {\"id\":\"job-8f2c\",\"object\":\"progress.event\",\"created\":1767000000,\"step\":\"m\",\"parts\":[{\"index\":0,\"change\":{\"text\":\" one more\"},\"finished\":null}]}\n\n");
    event_n = sprintf(event, "%x\r\n%s\r\n", d, data);
    begin_n = sprintf(begin, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n%s", event);
    end_n = sprintf(end, "%se\r\ndata: [DONE]\n\n\r\n0\r\n\r\n", event);
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), one = 1, e = epoll_create1(0);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, 4);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(atoi(v[1])), .sin_addr.s_addr = c > 2 ? inet_addr(v[2]) : htonl(INADDR_LOOPBACK)};
    if (c < 2 || bind(s, (void *)&a, sizeof a) || listen(s, 4096)) return 1;
    struct epoll_event w = {.events = EPOLLIN, .data.fd = s}, got[256];
    epoll_ctl(e, EPOLL_CTL_ADD, s, &w);
    for (;;) {
        int ms = -1;
        if (first != last) { long l = wait[first & 0x1ffff].due - now(); ms = l <= 0 ? 0 : (l + 999999) / 1000000; }
        int n = epoll_wait(e, got, 256, ms);
        for (int i = 0; i < n; i++) {
            int fd = got[i].data.fd;
            if (fd == s) {
                while ((fd = accept4(s, 0, 0, SOCK_NONBLOCK)) >= 0) {
                    if (fd >= MOST) { close(fd); continue; }
                    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, 4);
                    at[fd].n = at[fd].left = 0; at[fd].turn++;
                    w.data.fd = fd; epoll_ctl(e, EPOLL_CTL_ADD, fd, &w);
                }
                continue;
            }
            int r = recv(fd, at[fd].in + at[fd].n, sizeof at[fd].in - 1 - at[fd].n, 0);
            if (r <= 0) { at[fd].turn++; close(fd); continue; }
            at[fd].n += r; at[fd].in[at[fd].n] = 0;
            char *h = strstr(at[fd].in, "\r\n\r\n"), *l = h ? strcasestr(at[fd].in, "\ncontent-length:") : 0;
            int need = h ? h + 4 - at[fd].in + (l && l < h ? atoi(l + 16) : 0) : 1 << 30;
            if (at[fd].n < need) continue;
            at[fd].n = 0;
            if (at[fd].in[0] == 'P') { at[fd].left = EVENTS - 1; put(fd, begin, begin_n); later(fd); }
            else if (!strncmp(at[fd].in, "GET /api/", 9)) put(fd, list, list_n);
            else put(fd, small, small_n);
        }
        long t = now();
        while (first != last && wait[first & 0x1ffff].due <= t) {
            unsigned k = first++ & 0x1ffff; int fd = wait[k].fd;
            if (wait[k].turn != at[fd].turn || !at[fd].left) continue;
            if (--at[fd].left) { put(fd, event, event_n); later(fd); } else put(fd, end, end_n);
        }
    }
}
