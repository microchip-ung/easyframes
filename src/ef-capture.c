#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>
#include <stdio.h>
#include <fcntl.h>
#include <poll.h>
#include <errno.h>
#include "ef.h"


static struct capture *HEAD = 0;
static long START_MS = 0;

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

static struct capture * capture_by_pid(pid_t pid) {
    struct capture *p = HEAD;

    while (p) {
        if (p->pid == pid)
            return p;

        p = p->next;
    }

    return 0;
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
        b = bprintf("tcpdump --immediate-mode -i %s", s_elements[0]);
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
    bfree(b_tmp);
    b_tmp = 0;
    b_old = 0;
    if (!b)
        return -1;

    // Count
    if (s_elements[4] && *s_elements[4]) {
        b_old = b;
        b = bprintf("%s -c %s", b_old->data, s_elements[4]);
        bfree(b_old);
        b_old = 0;
        if (!b)
            return -1;
    }


    //b_old = b;
    //b = bprintf("%s > /dev/null", b_old->data);
    //bfree(b_old);
    //b_old = 0;


    c = calloc(1, sizeof(*c));

    if (!c) {
        bfree(b);
        return -1;
    }

    c->tcpdump_cmd = b;
    c->err_fd = -1;
    if (s_elements[4] && *s_elements[4])
        c->count = atoi(s_elements[4]);
    capture_push(c);

    return 0;
}

void signal_empty(int sig) {
}

void signal_child(int sig) {
    struct capture *c;
    int status;
    pid_t p;

    while (1) {
        p = waitpid(-1, &status, WNOHANG);
        if (p <= 0)
            return;

        c = capture_by_pid(p);
        if (c) {
            if (WIFEXITED(status)) {
                int res = WEXITSTATUS(status);
                c->running = 0;
                if (c->res == 0)
                    c->success = 1;
                po("PID %d exited with code %d\n", p, res);
            } else if (WIFSIGNALED(status)) {
                int s = WTERMSIG(status);
                c->running = 0;
                po("PID %d exited with signal %d\n", p, s);
            }
        }
    }
}

static int capture_execl(const char *c) {
    int res;

    res = execl("/bin/bash", "bash", "-c", c, (char *) NULL);
    return res;
}

static void capture_err_drain(struct capture *c) {
    char buf[1024];
    ssize_t n;

    while (c->err_fd >= 0) {
        n = read(c->err_fd, buf, sizeof(buf) - 1);

        if (n > 0) {
            buf[n] = 0;
            fwrite(buf, 1, n, stderr);
            if (strstr(buf, "listening on"))
                c->ready = 1;

        } else if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
            return;

        } else {
            close(c->err_fd);
            c->err_fd = -1;
            c->ready = 1;
        }
    }
}

static int capture_start(struct capture *c) {
    int pid;
    int fds[2] = {-1, -1};
    signal(SIGCHLD, &signal_child);

    if (pipe(fds) == 0) {
        fcntl(fds[0], F_SETFD, FD_CLOEXEC);
        fcntl(fds[1], F_SETFD, FD_CLOEXEC);
    } else {
        fds[0] = -1;
        fds[1] = -1;
    }

    pid = fork();

    if (pid == 0) {
        if (fds[1] >= 0)
            dup2(fds[1], 2);
        return capture_execl((char *)c->tcpdump_cmd->data);
    }

    if (fds[1] >= 0)
        close(fds[1]);

    if (pid > 0) {
        c->pid = pid;
        c->running = 1;
        po("PID %d -> %s\n", c->pid, c->tcpdump_cmd->data);
        if (fds[0] >= 0) {
            fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL) | O_NONBLOCK);
            c->err_fd = fds[0];
        } else {
            c->ready = 1;
        }

    } else if (fds[0] >= 0) {
        close(fds[0]);
    }

    return c->pid;
}

static long capture_ms_now() {
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void capture_sleep_until(long deadline_ms) {
    struct timespec ts;

    ts.tv_sec = deadline_ms / 1000;
    ts.tv_nsec = (deadline_ms % 1000) * 1000000L;
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) == EINTR)
        ;
}

static void capture_count_wait(long drain_end_ms) {
    struct capture *p;
    long deadline = START_MS + 6000;
    long now;
    int pending;

    if (deadline < drain_end_ms + 3000)
        deadline = drain_end_ms + 3000;

    while ((now = capture_ms_now()) < deadline) {
        signal_child(0);
        pending = 0;
        for (p = HEAD; p; p = p->next) {
            capture_err_drain(p);
            if (p->running && p->count > 0)
                pending++;
        }

        if (pending == 0)
            return;

        capture_sleep_until((now + 10 < deadline) ? now + 10 : deadline);
    }
}

static void capture_ready_wait(int timeout_ms) {
    struct pollfd pfd[64];
    struct capture *p;
    long end = capture_ms_now() + timeout_ms;
    long left;
    int n;

    while ((left = end - capture_ms_now()) > 0) {
        n = 0;
        for (p = HEAD; p && n < 64; p = p->next) {
            if (!p->ready && p->err_fd >= 0) {
                pfd[n].fd = p->err_fd;
                pfd[n].events = POLLIN;
                n++;
            }
        }

        if (n == 0)
            return;

        if (poll(pfd, n, left) < 0 && errno != EINTR)
            break;

        for (p = HEAD; p; p = p->next)
            capture_err_drain(p);
    }

    for (p = HEAD; p; p = p->next) {
        if (!p->ready)
            po("PID %d not ready after %d ms\n", p->pid, timeout_ms);
    }
}

int capture_all_start() {
    struct capture *p = HEAD;
    int all_ready = 1;

    START_MS = capture_ms_now();
    while (p) {
        capture_start(p);
        p = p->next;
    }

    for (p = HEAD; p; p = p->next) {
        if (!p->ready)
            all_ready = 0;
    }

    if (HEAD && !all_ready) {
        capture_ready_wait(3000);
    } else if (HEAD) {
        sleep(3);
    }

    return 0;
}

static void wait_poll(int times) {
    int i;
    struct capture *p;

    for (i = 0; i < times; ++i) {
        int j = 0;

        usleep(1000);
        signal_child(0);

        for (p = HEAD; p; p = p->next)
            capture_err_drain(p);

        // Check if we still have pending processes
        for (p = HEAD; p; p = p->next) {
            if (p->running)
                j++;
        }

        if (j == 0)
            break;
    }
}

int capture_all_stop() {
    struct capture *p;
    int cnt = 0;

    // Signal all running
    for (p = HEAD; p; p = p->next) {
        if (p->running) {
            cnt++;
        }
    }

    if (cnt) {
        // Apparently it take some time from the frame is received until it find
        // its way to pcap file.
        long drain_end = capture_ms_now() + 300;
        capture_sleep_until(drain_end);
        capture_count_wait(drain_end);
    }

    signal(SIGCHLD, signal_empty);

    // Signal all running
    for (p = HEAD; p; p = p->next) {
        if (p->running) {
            kill(p->pid, SIGINT);
        }
    }

    wait_poll(10000);

    // If processes are still runnign, then kill them
    for (p = HEAD; p; p = p->next) {
        if (p->running) {
            po("Killing: %d!\n", p->pid);
            kill(p->pid, SIGTERM);
        }
    }

    wait_poll(10000);

    p = HEAD;
    while (p) {
        struct capture *pp = p;
        p = p->next;
        capture_err_drain(pp);
        if (pp->err_fd >= 0)
            close(pp->err_fd);
        bfree(pp->tcpdump_cmd);
        free(pp);
    }

    return 0;
}

