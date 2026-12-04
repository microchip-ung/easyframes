#define _GNU_SOURCE
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include "ef.h"


#define CAPTURE_DRAIN_MS 1200
#define CAPTURE_COUNT_MS 6000
#define CAPTURE_COUNT_STOP_MS 3000

static struct capture *HEAD = 0;

int capture_cnt() {
    int i = 0;
    struct capture *p = HEAD;

    while (p) {
        i++;
        p = p->next;
    }

    return i;
}

static void capture_push(struct capture *c) {
    struct capture *p = HEAD;

    if (!HEAD) {
        HEAD = c;
        return;
    }

    while (p->next)
        p = p->next;

    p->next = c;
}

int capture_add(char *s) {
    // <if>,[<snaplen>],[<sync>],[<file>]
    const char *s_elements[5] = {};
    struct capture *c;
    buf_t *b, *b_old, *b_tmp;
    int i = 0;
    char *p;

    for (i = 0; s && i < 5; ++i) {
        s_elements[i] = s;

        if ((p = strchr(s, ','))) {
            *p = 0;
            s = p + 1;
        } else {
            s = 0;
        }
    }

    if (s_elements[0]) {
        b = bprintf("tcpdump -i %s", s_elements[0]);
    } else {
        return -1;
    }

    // snaplen
    if (s_elements[1] && *s_elements[1]) {
        b_old = b;
        b = bprintf("%s -s %s", b_old->data, s_elements[1]);
        bfree(b_old);
        b_old = 0;
        if (!b)
            return -1;
    }

    // sync
    if (s_elements[2] && *s_elements[2]) {
        b_old = b;
        b = bprintf("%s -j %s", b_old->data, s_elements[2]);
        bfree(b_old);
        b_old = 0;
        if (!b)
            return -1;
    }

    // file
    if (s_elements[3] && *s_elements[3]) {
        b_tmp = bprintf("%s", s_elements[3]);
    } else {
        b_tmp = bprintf("%s.pcap", s_elements[0]);
    }
    // pcap is not overwriting!!!
    unlink((char *)b_tmp->data);

    b_old = b;
    b = bprintf("%s -w %s", b_old->data, b_tmp->data);
    bfree(b_old);
    b_old = 0;
    if (!b) {
        bfree(b_tmp);
        return -1;
    }

    // Count
    if (s_elements[4] && *s_elements[4]) {
        b_old = b;
        b = bprintf("%s -c %s", b_old->data, s_elements[4]);
        bfree(b_old);
        b_old = 0;
        if (!b) {
            bfree(b_tmp);
            return -1;
        }
    }

    c = calloc(1, sizeof(*c));

    if (!c) {
        bfree(b);
        bfree(b_tmp);
        return -1;
    }

    c->tcpdump_cmd = b;
    c->file = b_tmp;
    c->ifname = s_elements[0];
    c->snaplen = s_elements[1] && *s_elements[1] ? atoi(s_elements[1]) : 0;
    c->tstamp = s_elements[2] && *s_elements[2] ? s_elements[2] : 0;
    c->count = s_elements[4] && *s_elements[4] ? atoi(s_elements[4]) : 0;
    c->exec_cmd = bprintf("exec %s", b->data);
    if (!c->exec_cmd) {
        bfree(b);
        bfree(b_tmp);
        free(c);
        return -1;
    }
    c->err_fd = -1;
    capture_push(c);

    return 0;
}

static void capture_execl(const char *c) {
    execl("/bin/bash", "bash", "-c", c, (char *) NULL);
    _exit(127);
}

static void capture_err_close(struct capture *c) {
    if (c->err_fd >= 0) {
        close(c->err_fd);
        c->err_fd = -1;
    }
}

static void capture_err_read(struct capture *c) {
    static const char key[] = "listening on";
    char buf[sizeof(c->err_tail) + 1024 + 1];
    ssize_t n;
    int len;

    while (c->err_fd >= 0) {
        len = c->err_tail_len;
        memcpy(buf, c->err_tail, len);

        n = read(c->err_fd, buf + len, sizeof(buf) - len - 1);
        if (n < 0 && errno == EINTR)
            continue;

        if (n < 0 && errno == EAGAIN)
            return;

        if (n <= 0) {
            capture_err_close(c);
            return;
        }

        fwrite(buf + len, 1, n, stderr);
        len += n;
        buf[len] = 0;

        if (strstr(buf, key))
            c->listening = 1;

        c->err_tail_len = len < (int)sizeof(key) - 1 ? len : (int)sizeof(key) - 1;
        memcpy(c->err_tail, buf + len - c->err_tail_len, c->err_tail_len);
    }
}

static int capture_start(struct capture *c) {
    int fds[2];
    int pid;

    if (pipe2(fds, O_CLOEXEC) < 0) {
        pe("pipe2: %s\n", strerror(errno));
        return -1;
    }

    fflush(stdout);
    fflush(stderr);
    pid = fork();

    if (pid == 0) {
        dup2(fds[1], 2);
        capture_execl((char *)c->exec_cmd->data);
    }

    close(fds[1]);

    if (pid < 0) {
        pe("fork: %s\n", strerror(errno));
        close(fds[0]);
        return -1;
    }

    fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL) | O_NONBLOCK);
    c->err_fd = fds[0];
    c->pid = pid;
    c->running = 1;
    po("PID %d -> %s\n", c->pid, c->tcpdump_cmd->data);

    return c->pid;
}

static int capture_pending(struct capture *c) {
    return c->err_fd >= 0 && !c->listening;
}

static void capture_deadline(int ms, struct timespec *end) {
    struct timespec now, d;

    d.tv_sec = ms / 1000;
    d.tv_nsec = (long)(ms % 1000) * 1000000L;
    clock_gettime(CLOCK_MONOTONIC, &now);
    ts_add(&now, &d, end);
}

static int capture_time_left(const struct timespec *end, struct timespec *left) {
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    if (!ts_less(&now, end))
        return 0;

    ts_sub(end, &now, left);
    return 1;
}

static int capture_poll(const struct timespec *end,
                        int (*want)(struct capture *)) {
    struct timespec left;
    struct pollfd pfds[100];
    struct capture *p;
    int n = 0;

    for (p = HEAD; p && n < 100; p = p->next) {
        if (!want(p))
            continue;

        pfds[n].fd = p->err_fd;
        pfds[n].events = POLLIN;
        n++;
    }

    if (n == 0 || !capture_time_left(end, &left))
        return 0;

    if (ppoll(pfds, n, &left, NULL) < 0 && errno != EINTR)
        return 0;

    for (p = HEAD; p; p = p->next)
        capture_err_read(p);

    return 1;
}

static void capture_wait_listening(int timeout_ms) {
    struct timespec end;
    struct capture *p;

    capture_deadline(timeout_ms, &end);
    while (capture_poll(&end, capture_pending))
        ;

    for (p = HEAD; p; p = p->next) {
        if (p->listening || p->pid <= 0)
            continue;

        if (p->err_fd < 0)
            pe("PID %d exited before it was listening\n", p->pid);
        else
            pe("PID %d not listening after %d ms\n", p->pid, timeout_ms);
    }
}

static struct timespec capture_count_end;

static void tcpdump_all_start() {
    struct capture *p;

    capture_deadline(CAPTURE_COUNT_MS, &capture_count_end);

    for (p = HEAD; p; p = p->next)
        capture_start(p);

    capture_wait_listening(3000);
}

static int capture_reap(struct capture *c, int flags) {
    int status;
    pid_t r;

    do {
        r = waitpid(c->pid, &status, flags);
    } while (r < 0 && errno == EINTR);

    if (r == 0)
        return 0;

    c->running = 0;

    if (r != c->pid)
        return 1;

    if (WIFEXITED(status))
        po("PID %d exited with code %d\n", c->pid, WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        po("PID %d exited with signal %d\n", c->pid, WTERMSIG(status));

    return 1;
}

static int capture_alive(struct capture *c) {
    return c->running && c->err_fd >= 0;
}

static int capture_reap_closed(void) {
    struct capture *p;
    int cnt = 0;

    for (p = HEAD; p; p = p->next) {
        if (p->running && p->err_fd < 0 && !capture_reap(p, WNOHANG))
            cnt++;
    }

    return cnt;
}

static void capture_wait_exit(int timeout_ms) {
    struct timespec end, left, tick = { 0, 1000000 };
    int closed;

    capture_deadline(timeout_ms, &end);
    while (1) {
        closed = capture_reap_closed();

        if (capture_poll(&end, capture_alive))
            continue;

        if (!closed || !capture_time_left(&end, &left))
            break;

        nanosleep(&tick, 0);
    }
}

static int capture_signal(int sig, const char *msg) {
    struct capture *p;
    int cnt = 0;

    for (p = HEAD; p; p = p->next) {
        if (!p->running)
            continue;

        if (msg)
            po("%s: %d!\n", msg, p->pid);

        kill(p->pid, sig);
        cnt++;
    }

    return cnt;
}

static int capture_count_alive(struct capture *c) {
    return capture_alive(c) && c->count > 0;
}

static void tcpdump_all_stop() {
    struct timespec end;
    struct capture *p;

    capture_deadline(CAPTURE_COUNT_STOP_MS, &end);
    if (ts_less(&capture_count_end, &end))
        capture_count_end = end;

    capture_deadline(CAPTURE_DRAIN_MS, &end);
    while (capture_poll(&end, capture_alive))
        ;

    while (capture_poll(&capture_count_end, capture_count_alive))
        ;

    if (capture_signal(SIGINT, NULL))
        capture_wait_exit(10000);

    if (capture_signal(SIGTERM, "Killing"))
        capture_wait_exit(10000);

    if (capture_signal(SIGKILL, "Killing")) {
        for (p = HEAD; p; p = p->next) {
            if (p->running)
                capture_reap(p, 0);
        }
    }

    for (p = HEAD; p; p = p->next) {
        capture_err_read(p);
        capture_err_close(p);
    }
}

int capture_use_tcpdump() {
#ifdef HAS_LIBPCAP
    const char *env = getenv("EF_CAPTURE_TCPDUMP");

    return env && *env && strcmp(env, "0") != 0;
#else
    return 1;
#endif
}

int capture_all_start() {
    if (!HEAD)
        return 0;

    if (capture_use_tcpdump()) {
        tcpdump_all_start();
        return 0;
    }

#ifdef HAS_LIBPCAP
    return capture_pcap_start(HEAD);
#else
    return 0;
#endif
}

int capture_all_stop() {
    struct capture *p;

    if (!HEAD)
        return 0;

    if (capture_use_tcpdump())
        tcpdump_all_stop();
#ifdef HAS_LIBPCAP
    else
        capture_pcap_stop(HEAD);
#endif

    p = HEAD;
    while (p) {
        struct capture *pp = p;
        p = p->next;
        bfree(pp->tcpdump_cmd);
        bfree(pp->exec_cmd);
        bfree(pp->file);
        free(pp);
    }
    HEAD = 0;

    return 0;
}

