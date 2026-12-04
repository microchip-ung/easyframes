#define _GNU_SOURCE
#include "ef.h"

#ifdef HAS_LIBPCAP
#include <pthread.h>
#include <poll.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/eventfd.h>
#include <pcap/pcap.h>

#define CAPTURE_PCAP_SNAPLEN    262144
#define CAPTURE_PCAP_BUFFER     (32 * 1024 * 1024)
#define CAPTURE_PCAP_TIMEOUT_MS 10
#define CAPTURE_PCAP_IDLE_MS    200
#define CAPTURE_PCAP_DRAIN_MS   3000
#define CAPTURE_PCAP_COUNT_MS   6000

typedef struct {
    pcap_t        *p;
    pcap_dumper_t *d;
    int            fd;
    unsigned long  captured;
} capture_pcap_t;

static pthread_t capture_thread;
static int capture_thread_running;
static int capture_stop_fd = -1;
static int64_t capture_last_rx_ns;
static int64_t capture_start_ns;
static pthread_mutex_t capture_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t capture_cond;

static int64_t capture_now_ns() {
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * NSEC_PER_SEC + now.tv_nsec;
}

static void capture_pcap_cb(u_char *user, const struct pcap_pkthdr *h,
                            const u_char *bytes) {
    struct capture *c = (struct capture *)user;
    capture_pcap_t *cp = c->pcap;

    if (c->count > 0 && cp->captured >= (unsigned long)c->count)
        return;

    pcap_dump((u_char *)cp->d, h, bytes);
    __atomic_store_n(&cp->captured, cp->captured + 1, __ATOMIC_RELAXED);
}

static int capture_pcap_done(struct capture *c) {
    capture_pcap_t *cp = c->pcap;

    return c->count > 0 &&
           __atomic_load_n(&cp->captured, __ATOMIC_RELAXED) >= (unsigned long)c->count;
}

static void capture_pcap_read(struct capture *c) {
    capture_pcap_t *cp = c->pcap;
    int r, done;

    if (!cp || !cp->p)
        return;

    while (1) {
        done = capture_pcap_done(c);

        r = pcap_dispatch(cp->p, -1, capture_pcap_cb, (u_char *)c);
        if (r <= 0)
            break;

        if (done)
            continue;

        __atomic_store_n(&capture_last_rx_ns, capture_now_ns(), __ATOMIC_RELAXED);
        pthread_mutex_lock(&capture_lock);
        pthread_cond_broadcast(&capture_cond);
        pthread_mutex_unlock(&capture_lock);
    }

    if (r == PCAP_ERROR)
        pe("CAPTURE %s: %s\n", c->ifname, pcap_geterr(cp->p));
}

static int capture_pcap_poll_timeout(struct capture *head) {
    const struct timeval *tv;
    struct capture *c;
    int ms = -1, t;

    for (c = head; c; c = c->next) {
        capture_pcap_t *cp = c->pcap;

        if (!cp)
            continue;

        tv = pcap_get_required_select_timeout(cp->p);
        if (!tv)
            continue;

        t = tv->tv_sec * 1000 + tv->tv_usec / 1000;
        if (ms < 0 || t < ms)
            ms = t;
    }

    return ms;
}

static void *capture_pcap_thread(void *arg) {
    struct capture *head = arg, *c;
    struct pollfd pfds[101];
    int n, timeout_ms;

    timeout_ms = capture_pcap_poll_timeout(head);

    while (1) {
        n = 0;
        pfds[n].fd = capture_stop_fd;
        pfds[n].events = POLLIN;
        n++;

        for (c = head; c && n < 101; c = c->next) {
            capture_pcap_t *cp = c->pcap;

            if (!cp || cp->fd < 0)
                continue;

            pfds[n].fd = cp->fd;
            pfds[n].events = POLLIN;
            n++;
        }

        if (poll(pfds, n, timeout_ms) < 0 && errno != EINTR) {
            pe("CAPTURE poll: %s\n", strerror(errno));
            break;
        }

        if (pfds[0].revents)
            break;

        for (c = head; c; c = c->next)
            capture_pcap_read(c);
    }

    for (c = head; c; c = c->next)
        capture_pcap_read(c);

    return 0;
}

static int capture_pcap_open(struct capture *c) {
    char err[PCAP_ERRBUF_SIZE];
    capture_pcap_t *cp;
    int r, t;

    cp = calloc(1, sizeof(*cp));
    if (!cp)
        return -1;

    cp->fd = -1;
    cp->p = pcap_create(c->ifname, err);
    if (!cp->p) {
        pe("CAPTURE %s: %s\n", c->ifname, err);
        free(cp);
        return -1;
    }

    pcap_set_snaplen(cp->p, c->snaplen > 0 ? c->snaplen : CAPTURE_PCAP_SNAPLEN);
    pcap_set_promisc(cp->p, 1);
    pcap_set_timeout(cp->p, CAPTURE_PCAP_TIMEOUT_MS);
    pcap_set_buffer_size(cp->p, CAPTURE_PCAP_BUFFER);

    if (c->tstamp) {
        t = pcap_tstamp_type_name_to_val(c->tstamp);
        if (t == PCAP_ERROR) {
            pe("CAPTURE %s: invalid time stamp type %s\n", c->ifname, c->tstamp);
            goto err;
        }

        if (pcap_set_tstamp_type(cp->p, t) != 0)
            pe("CAPTURE %s: WARNING: time stamp type %s not supported\n",
               c->ifname, c->tstamp);
    }

    r = pcap_activate(cp->p);
    if (r < 0) {
        pe("CAPTURE %s: %s: %s\n", c->ifname, pcap_statustostr(r),
           pcap_geterr(cp->p));
        goto err;
    }

    if (r > 0)
        pe("CAPTURE %s: WARNING: %s: %s\n", c->ifname, pcap_statustostr(r),
           pcap_geterr(cp->p));

    if (pcap_setnonblock(cp->p, 1, err) < 0) {
        pe("CAPTURE %s: %s\n", c->ifname, err);
        goto err;
    }

    cp->d = pcap_dump_open(cp->p, (char *)c->file->data);
    if (!cp->d) {
        pe("CAPTURE %s: %s\n", c->ifname, pcap_geterr(cp->p));
        goto err;
    }

    cp->fd = pcap_get_selectable_fd(cp->p);
    c->pcap = cp;
    po("CAPTURE %16s -> %s\n", c->ifname, (char *)c->file->data);

    return 0;

err:
    pcap_close(cp->p);
    free(cp);
    return -1;
}

int capture_pcap_start(struct capture *head) {
    pthread_condattr_t attr;
    struct capture *c;
    int n = 0;

    capture_start_ns = capture_now_ns();

    for (c = head; c; c = c->next) {
        if (capture_pcap_open(c) == 0)
            n++;
    }

    if (!n)
        return 0;

    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    pthread_cond_init(&capture_cond, &attr);
    pthread_condattr_destroy(&attr);

    capture_stop_fd = eventfd(0, EFD_CLOEXEC);
    if (capture_stop_fd < 0) {
        pe("eventfd: %s\n", strerror(errno));
        pthread_cond_destroy(&capture_cond);
        return -1;
    }

    if (pthread_create(&capture_thread, 0, capture_pcap_thread, head) != 0) {
        pe("pthread_create failed\n");
        pthread_cond_destroy(&capture_cond);
        close(capture_stop_fd);
        capture_stop_fd = -1;
        return -1;
    }

    capture_thread_running = 1;

    return 0;
}

static int capture_pcap_count_pending(struct capture *head) {
    struct capture *c;

    for (c = head; c; c = c->next) {
        if (c->pcap && c->count > 0 && !capture_pcap_done(c))
            return 1;
    }

    return 0;
}

static int capture_pcap_uncounted(struct capture *head) {
    struct capture *c;

    for (c = head; c; c = c->next) {
        if (c->pcap && c->count <= 0)
            return 1;
    }

    return 0;
}

static void capture_pcap_drain(struct capture *head) {
    int64_t start = capture_now_ns(), last, end, now;
    int64_t idle = (int64_t)CAPTURE_PCAP_IDLE_MS * 1000000L;
    int64_t max = start + (int64_t)CAPTURE_PCAP_DRAIN_MS * 1000000L;
    int64_t count_max = capture_start_ns + (int64_t)CAPTURE_PCAP_COUNT_MS * 1000000L;
    struct timespec ts;

    if (count_max < max)
        count_max = max;

    pthread_mutex_lock(&capture_lock);
    while (1) {
        if (capture_pcap_count_pending(head)) {
            end = count_max;
        } else if (!capture_pcap_uncounted(head)) {
            break;
        } else {
            last = __atomic_load_n(&capture_last_rx_ns, __ATOMIC_RELAXED);
            if (last < start)
                last = start;

            end = last + idle;
            if (end > max)
                end = max;
        }

        now = capture_now_ns();
        if (now >= end)
            break;

        ts.tv_sec = end / NSEC_PER_SEC;
        ts.tv_nsec = end % NSEC_PER_SEC;
        pthread_cond_timedwait(&capture_cond, &capture_lock, &ts);
    }
    pthread_mutex_unlock(&capture_lock);
}

static void capture_pcap_stats(struct capture *c) {
    capture_pcap_t *cp = c->pcap;
    struct pcap_stat st;

    if (pcap_stats(cp->p, &st) < 0) {
        po("CAPTURE %16s: %lu packets captured\n", c->ifname, cp->captured);
        return;
    }

    po("CAPTURE %16s: %lu packets captured, %u received by filter, "
       "%u dropped by kernel\n", c->ifname, cp->captured, st.ps_recv,
       st.ps_drop);
}

void capture_pcap_stop(struct capture *head) {
    uint64_t one = 1;
    struct capture *c;

    if (capture_thread_running) {
        capture_pcap_drain(head);

        if (write(capture_stop_fd, &one, sizeof(one)) != sizeof(one))
            pe("eventfd write: %s\n", strerror(errno));

        pthread_join(capture_thread, 0);
        pthread_cond_destroy(&capture_cond);
        capture_thread_running = 0;
    }

    if (capture_stop_fd >= 0) {
        close(capture_stop_fd);
        capture_stop_fd = -1;
    }

    for (c = head; c; c = c->next) {
        capture_pcap_t *cp = c->pcap;

        if (!cp)
            continue;

        capture_pcap_stats(c);
        pcap_dump_close(cp->d);
        pcap_close(cp->p);
        free(cp);
        c->pcap = 0;
    }
}
#endif
