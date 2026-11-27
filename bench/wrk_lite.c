// SPDX-License-Identifier: Apache-2.0
// wrk_lite.c: Multi-threaded Linux epoll HTTP/1.1 Keep-Alive load generator
// Standard wrk-style client with microsecond latency histogram, strict HTTP 200
// + body verification, error/drop accounting, and JSON output.
// Compile: gcc -O3 -pthread -o bin/wrk_lite bench/wrk_lite.c

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_LAT_US 1000000  // 1-us resolution up to 1.0 s
#define OVERFLOW_BUCKETS 10 // 1-10 s in 1s buckets
#define TOTAL_BUCKETS (MAX_LAT_US + OVERFLOW_BUCKETS + 1)
#define RX_CAP 4096

static inline uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

typedef struct {
    int fd;
    int state; // 0=closed, 1=connecting, 2=writing, 3=reading
    uint64_t req_start_ns;
    size_t wpos;
    size_t rlen;
    int hdr_end;
    int content_len;
    int status_code;
    char rbuf[RX_CAP];
} conn_t;

typedef struct {
    int tid;
    int port;
    int conns;
    double duration_s;
    double warmup_s;
    const char *req_buf;
    size_t req_len;
    const char *expect_body;
    size_t expect_body_len;
    uint64_t ok_reqs;
    uint64_t bad_status;
    uint64_t bad_body;
    uint64_t conn_errs;
    uint64_t io_errs;
    uint64_t timeouts;
    uint64_t bytes_rx;
    uint64_t max_lat_us;
    uint64_t *hist;
} worker_t;

static void close_conn(int ep, conn_t *c) {
    if (c->fd >= 0) {
        epoll_ctl(ep, EPOLL_CTL_DEL, c->fd, NULL);
        close(c->fd);
        c->fd = -1;
    }
    c->state = 0;
    c->rlen = 0;
    c->wpos = 0;
    c->hdr_end = -1;
    c->content_len = -1;
    c->status_code = 0;
}

static int start_conn(int ep, conn_t *c, int port, worker_t *w, int measure) {
    close_conn(ep, c);
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        if (measure) w->conn_errs++;
        return -1;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int r = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (r < 0 && errno != EINPROGRESS) {
        close(fd);
        if (measure) w->conn_errs++;
        return -1;
    }
    c->fd = fd;
    c->state = (r == 0) ? 2 : 1;
    c->wpos = 0;
    c->rlen = 0;
    c->hdr_end = -1;
    c->content_len = -1;
    c->status_code = 0;
    c->req_start_ns = mono_ns();

    struct epoll_event ev;
    ev.events = EPOLLOUT | EPOLLERR | EPOLLHUP;
    ev.data.ptr = c;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) < 0) {
        close(fd);
        c->fd = -1;
        c->state = 0;
        if (measure) w->conn_errs++;
        return -1;
    }
    return 0;
}

static int parse_response_headers(conn_t *c) {
    for (size_t i = 0; i + 3 < c->rlen; i++) {
        if (c->rbuf[i] == '\r' && c->rbuf[i + 1] == '\n' &&
            c->rbuf[i + 2] == '\r' && c->rbuf[i + 3] == '\n') {
            c->hdr_end = (int)(i + 4);
            // Parse status code from "HTTP/1.x NNN"
            if (c->hdr_end >= 12 && memcmp(c->rbuf, "HTTP/1.", 7) == 0 && c->rbuf[8] == ' ') {
                c->status_code = (c->rbuf[9] - '0') * 100 +
                                 (c->rbuf[10] - '0') * 10 +
                                 (c->rbuf[11] - '0');
            } else {
                c->status_code = -1;
            }
            c->content_len = -1;
            // Scan Content-Length header case-insensitively
            size_t p = 0;
            while (p < (size_t)c->hdr_end) {
                size_t eol = p;
                while (eol < (size_t)c->hdr_end && c->rbuf[eol] != '\r') eol++;
                if (eol - p > 15 && strncasecmp(c->rbuf + p, "Content-Length:", 15) == 0) {
                    size_t v = p + 15;
                    while (v < eol && (c->rbuf[v] == ' ' || c->rbuf[v] == '\t')) v++;
                    int cl = 0;
                    while (v < eol && c->rbuf[v] >= '0' && c->rbuf[v] <= '9') {
                        cl = cl * 10 + (c->rbuf[v] - '0');
                        v++;
                    }
                    c->content_len = cl;
                }
                p = eol + 2;
            }
            return 1;
        }
    }
    return 0;
}

static void record_lat(worker_t *w, uint64_t lat_ns) {
    uint64_t us = lat_ns / 1000ULL;
    if (us > w->max_lat_us) w->max_lat_us = us;
    if (us < MAX_LAT_US) {
        w->hist[us]++;
    } else {
        uint64_t s = us / 1000000ULL;
        if (s > OVERFLOW_BUCKETS) s = OVERFLOW_BUCKETS;
        w->hist[MAX_LAT_US + s]++;
    }
}

static void send_request(int ep, conn_t *c, worker_t *w, int measure) {
    while (c->wpos < w->req_len) {
        ssize_t n = send(c->fd, w->req_buf + c->wpos, w->req_len - c->wpos, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) {
            c->wpos += (size_t)n;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct epoll_event ev;
            ev.events = EPOLLOUT | EPOLLERR | EPOLLHUP;
            ev.data.ptr = c;
            epoll_ctl(ep, EPOLL_CTL_MOD, c->fd, &ev);
            c->state = 2;
            return;
        } else {
            if (measure) w->io_errs++;
            start_conn(ep, c, w->port, w, measure);
            return;
        }
    }
    c->state = 3;
    c->rlen = 0;
    c->hdr_end = -1;
    c->content_len = -1;
    c->status_code = 0;
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLERR | EPOLLHUP;
    ev.data.ptr = c;
    epoll_ctl(ep, EPOLL_CTL_MOD, c->fd, &ev);
}

static void *worker_main(void *arg) {
    worker_t *w = (worker_t *)arg;
    w->hist = calloc(TOTAL_BUCKETS, sizeof(uint64_t));
    if (!w->hist) return NULL;

    int ep = epoll_create1(EPOLL_CLOEXEC);
    conn_t *conns = calloc((size_t)w->conns, sizeof(conn_t));
    struct epoll_event *evs = calloc((size_t)(w->conns + 16), sizeof(struct epoll_event));
    for (int i = 0; i < w->conns; i++) {
        conns[i].fd = -1;
        start_conn(ep, &conns[i], w->port, w, 0);
    }

    uint64_t t0 = mono_ns();
    uint64_t warm_end = t0 + (uint64_t)(w->warmup_s * 1e9);
    uint64_t run_end = warm_end + (uint64_t)(w->duration_s * 1e9);
    uint64_t last_reap = t0;

    while (1) {
        uint64_t now = mono_ns();
        if (now >= run_end) break;
        int measure = (now >= warm_end);

        int n = epoll_wait(ep, evs, w->conns + 16, 20);
        now = mono_ns();
        measure = (now >= warm_end && now < run_end);

        for (int i = 0; i < n; i++) {
            conn_t *c = (conn_t *)evs[i].data.ptr;
            uint32_t e = evs[i].events;

            if (e & (EPOLLERR | EPOLLHUP)) {
                if (!(e & EPOLLIN)) {
                    if (measure) w->io_errs++;
                    start_conn(ep, c, w->port, w, measure);
                    continue;
                }
            }

            if (c->state == 1 && (e & EPOLLOUT)) {
                int soerr = 0;
                socklen_t sl = sizeof(soerr);
                if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) < 0 || soerr != 0) {
                    if (measure) w->conn_errs++;
                    start_conn(ep, c, w->port, w, measure);
                    continue;
                }
                c->state = 2;
                c->wpos = 0;
                c->req_start_ns = now;
                send_request(ep, c, w, measure);
                continue;
            }

            if (c->state == 2 && (e & EPOLLOUT)) {
                send_request(ep, c, w, measure);
                continue;
            }

            if (c->state == 3 && (e & EPOLLIN)) {
                while (1) {
                    ssize_t r = recv(c->fd, c->rbuf + c->rlen, RX_CAP - c->rlen, MSG_DONTWAIT);
                    if (r > 0) {
                        c->rlen += (size_t)r;
                        if (measure) w->bytes_rx += (uint64_t)r;
                        if (c->hdr_end < 0) parse_response_headers(c);
                        if (c->hdr_end >= 0 && c->content_len >= 0 &&
                            c->rlen >= (size_t)(c->hdr_end + c->content_len)) {
                            uint64_t done_ns = mono_ns();
                            if (measure) {
                                if (c->status_code != 200) {
                                    w->bad_status++;
                                } else if (w->expect_body_len > 0 &&
                                           ((size_t)c->content_len != w->expect_body_len ||
                                            memcmp(c->rbuf + c->hdr_end, w->expect_body, w->expect_body_len) != 0)) {
                                    w->bad_body++;
                                } else {
                                    w->ok_reqs++;
                                    record_lat(w, done_ns - c->req_start_ns);
                                }
                            }
                            if (done_ns >= run_end) break;
                            // Reuse persistent HTTP/1.1 connection immediately
                            c->wpos = 0;
                            c->req_start_ns = done_ns;
                            send_request(ep, c, w, (done_ns >= warm_end && done_ns < run_end));
                            break;
                        }
                        if (c->rlen >= RX_CAP) {
                            if (measure) w->io_errs++;
                            start_conn(ep, c, w->port, w, measure);
                            break;
                        }
                    } else if (r == 0) {
                        // Server closed connection (e.g. keepalive limit or HTTP/1.0)
                        if (c->hdr_end >= 0 && c->content_len < 0 && c->status_code == 200) {
                            uint64_t done_ns = mono_ns();
                            if (measure) {
                                w->ok_reqs++;
                                record_lat(w, done_ns - c->req_start_ns);
                            }
                        } else if (c->rlen > 0 && measure) {
                            w->io_errs++;
                        }
                        start_conn(ep, c, w->port, w, measure);
                        break;
                    } else {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        if (measure) w->io_errs++;
                        start_conn(ep, c, w->port, w, measure);
                        break;
                    }
                }
            }
        }

        // Reap stuck connections or retry closed slots every 250ms
        now = mono_ns();
        if (now > last_reap && now - last_reap > 250000000ULL) {
            last_reap = now;
            for (int i = 0; i < w->conns; i++) {
                if (conns[i].state == 0) {
                    start_conn(ep, &conns[i], w->port, w, measure);
                } else if (now > conns[i].req_start_ns && now - conns[i].req_start_ns > 3000000000ULL) {
                    if (measure) w->timeouts++;
                    start_conn(ep, &conns[i], w->port, w, measure);
                }
            }
        }
    }

    for (int i = 0; i < w->conns; i++) close_conn(ep, &conns[i]);
    free(evs);
    free(conns);
    close(ep);
    return NULL;
}

static uint64_t hist_percentile(const uint64_t *h, uint64_t total, double pct) {
    if (total == 0) return 0;
    uint64_t target = (uint64_t)((pct / 100.0) * (double)total);
    if (target == 0) target = 1;
    uint64_t acc = 0;
    for (int i = 0; i < MAX_LAT_US; i++) {
        acc += h[i];
        if (acc >= target) return (uint64_t)i;
    }
    for (int i = 0; i <= OVERFLOW_BUCKETS; i++) {
        acc += h[MAX_LAT_US + i];
        if (acc >= target) return (uint64_t)(i + 1) * 1000000ULL;
    }
    return 10000000ULL;
}

int main(int argc, char **argv) {
    if (argc < 6) {
        fprintf(stderr, "usage: %s <port> <path> <threads> <conns> <duration_s> [warmup_s] [expect_body]\n", argv[0]);
        return 2;
    }
    int port = atoi(argv[1]);
    const char *path = argv[2];
    int threads = atoi(argv[3]);
    int conns = atoi(argv[4]);
    double duration_s = atof(argv[5]);
    double warmup_s = (argc >= 7) ? atof(argv[6]) : 0.5;
    const char *expect_body = (argc >= 8) ? argv[7] : "";
    if (threads > conns) threads = conns;
    if (threads < 1) threads = 1;

    char req_buf[512];
    int req_len = snprintf(req_buf, sizeof(req_buf),
                           "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: keep-alive\r\n\r\n",
                           path, port);

    worker_t *ws = calloc((size_t)threads, sizeof(worker_t));
    pthread_t *pths = calloc((size_t)threads, sizeof(pthread_t));
    int base_c = conns / threads;
    int extra_c = conns % threads;

    uint64_t wall0 = mono_ns();
    for (int t = 0; t < threads; t++) {
        ws[t].tid = t;
        ws[t].port = port;
        ws[t].conns = base_c + (t < extra_c ? 1 : 0);
        ws[t].duration_s = duration_s;
        ws[t].warmup_s = warmup_s;
        ws[t].req_buf = req_buf;
        ws[t].req_len = (size_t)req_len;
        ws[t].expect_body = expect_body;
        ws[t].expect_body_len = strlen(expect_body);
        pthread_create(&pths[t], NULL, worker_main, &ws[t]);
    }
    for (int t = 0; t < threads; t++) pthread_join(pths[t], NULL);
    uint64_t wall1 = mono_ns();

    uint64_t *merged = calloc(TOTAL_BUCKETS, sizeof(uint64_t));
    uint64_t ok = 0, bad_st = 0, bad_b = 0, cerr = 0, ierr = 0, tmo = 0, brx = 0, max_us = 0;
    for (int t = 0; t < threads; t++) {
        ok += ws[t].ok_reqs;
        bad_st += ws[t].bad_status;
        bad_b += ws[t].bad_body;
        cerr += ws[t].conn_errs;
        ierr += ws[t].io_errs;
        tmo += ws[t].timeouts;
        brx += ws[t].bytes_rx;
        if (ws[t].max_lat_us > max_us) max_us = ws[t].max_lat_us;
        for (int b = 0; b < TOTAL_BUCKETS; b++) merged[b] += ws[t].hist[b];
        free(ws[t].hist);
    }

    double elapsed_s = ((double)(wall1 - wall0) / 1e9) - warmup_s;
    if (elapsed_s <= 0.001) elapsed_s = duration_s;
    double rps = (double)ok / duration_s;
    uint64_t total_errs = bad_st + bad_b + cerr + ierr + tmo;
    double err_pct = (ok + total_errs > 0) ? (100.0 * (double)total_errs / (double)(ok + total_errs)) : 0.0;
    uint64_t p50 = hist_percentile(merged, ok, 50.0);
    uint64_t p95 = hist_percentile(merged, ok, 95.0);
    uint64_t p99 = hist_percentile(merged, ok, 99.0);
    uint64_t p999 = hist_percentile(merged, ok, 99.9);

    printf("{\"port\":%d,\"path\":\"%s\",\"threads\":%d,\"conns\":%d,\"duration_s\":%.3f,"
           "\"ok_reqs\":%llu,\"rps\":%.2f,\"p50_us\":%llu,\"p95_us\":%llu,\"p99_us\":%llu,"
           "\"p999_us\":%llu,\"max_us\":%llu,\"bad_status\":%llu,\"bad_body\":%llu,"
           "\"conn_errs\":%llu,\"io_errs\":%llu,\"timeouts\":%llu,\"total_errs\":%llu,"
           "\"err_pct\":%.4f,\"bytes_rx\":%llu}\n",
           port, path, threads, conns, duration_s,
           (unsigned long long)ok, rps,
           (unsigned long long)p50, (unsigned long long)p95, (unsigned long long)p99,
           (unsigned long long)p999, (unsigned long long)max_us,
           (unsigned long long)bad_st, (unsigned long long)bad_b,
           (unsigned long long)cerr, (unsigned long long)ierr, (unsigned long long)tmo,
           (unsigned long long)total_errs, err_pct, (unsigned long long)brx);

    free(merged);
    free(ws);
    free(pths);
    return 0;
}
