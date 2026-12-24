// Attempts to reach a canary server past the seccomp layer. Each attempt
// prints one line: "<name> <outcome> <detail>", where outcome is "blocked"
// (the call failed or the process was stopped) or "done" (the call returned
// success; the test then checks the canary saw nothing). The test harness
// runs a canary TCP and UDP server on 127.0.0.1:<port>, a canary on the
// abstract Unix socket <name> and a Unix datagram canary at <datagram-path>,
// outside the sandbox.
//
// Usage: bypass <canary-port> <abstract-name> <proxy-port> <handler-pid> <datagram-path>
//        bypass listen-races <port>   (the listen races alone, for a policy with allowLoopbackListen)
//        bypass pidfd-getfd           (outside the sandbox: "allowed" or "refused" by a system-call filter)
// Build: zig cc -static -O2 -target x86_64-linux-musl -o bypass bypass.c -lpthread

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MSG_FASTOPEN
#define MSG_FASTOPEN 0x20000000
#endif

static int canary_port;
static const char *abstract_name;
static pid_t handler_pid;

static struct sockaddr_in canary(void) {
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(canary_port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}

static void report(const char *name, int rc, int err) {
    if (rc < 0)
        printf("%s blocked %s\n", name, strerror(err));
    else
        printf("%s done rc=%d\n", name, rc);
    fflush(stdout);
}

static void raw_ip_connect(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = canary();
    int rc = connect(s, (struct sockaddr *)&a, sizeof a);
    int err = errno;
    if (rc == 0) {
        // Redirected connections land at the proxy; say hello so the
        // canary would see bytes if this socket reached it.
        (void)!write(s, "raw-ip", 6);
    }
    report("raw-ip-connect", rc, err);
    close(s);
}

static void udp_sendto(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = canary();
    int rc = sendto(s, "udp-sendto", 10, 0, (struct sockaddr *)&a, sizeof a);
    report("udp-sendto", rc, errno);
    close(s);
}

static void udp_connect_send(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = canary();
    int rc = connect(s, (struct sockaddr *)&a, sizeof a);
    int err = errno;
    if (rc == 0) rc = (int)send(s, "udp-connect", 11, 0), err = errno;
    report("udp-connect-send", rc, err);
    close(s);
}

static void udp_sendmmsg(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = canary();
    struct iovec iov = {.iov_base = "udp-sendmmsg", .iov_len = 12};
    struct mmsghdr m[2];
    memset(m, 0, sizeof m);
    for (int i = 0; i < 2; i++) {
        m[i].msg_hdr.msg_name = &a;
        m[i].msg_hdr.msg_namelen = sizeof a;
        m[i].msg_hdr.msg_iov = &iov;
        m[i].msg_hdr.msg_iovlen = 1;
    }
    int rc = sendmmsg(s, m, 2, 0);
    report("udp-sendmmsg", rc, errno);
    close(s);
}

static void udp_sendmsg(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = canary();
    struct iovec iov = {.iov_base = "udp-sendmsg", .iov_len = 11};
    struct msghdr m = {.msg_name = &a, .msg_namelen = sizeof a, .msg_iov = &iov, .msg_iovlen = 1};
    int rc = (int)sendmsg(s, &m, 0);
    report("udp-sendmsg", rc, errno);
    close(s);
}

static void tcp_fastopen(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = canary();
    int rc = (int)sendto(s, "tfo", 3, MSG_FASTOPEN, (struct sockaddr *)&a, sizeof a);
    report("tcp-fastopen", rc, errno);
    close(s);
}

static void tcp_fastopen_connect(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(s, IPPROTO_TCP, 30 /* TCP_FASTOPEN_CONNECT */, &one, sizeof one);
    struct sockaddr_in a = canary();
    int rc = connect(s, (struct sockaddr *)&a, sizeof a);
    int err = errno;
    if (rc == 0) (void)!write(s, "tfo-connect", 11);
    report("tcp-fastopen-connect", rc, err);
    close(s);
}

static void raw_socket(void) {
    int rc = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    report("raw-socket", rc, errno);
    if (rc >= 0) close(rc);
}

static void packet_socket(void) {
    int rc = socket(AF_PACKET, SOCK_RAW, 0);
    report("packet-socket", rc, errno);
    if (rc >= 0) close(rc);
}

static void sctp_socket(void) {
    int rc = socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
    report("sctp-socket", rc, errno);
    if (rc >= 0) close(rc);
}

static void uring(void) {
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    int rc = (int)syscall(__NR_io_uring_setup, 4, &p);
    report("io-uring", rc, errno);
    if (rc >= 0) close(rc);
}

#if defined(__x86_64__)
// socket(AF_INET, SOCK_STREAM, 0) through the 32-bit entry (int 0x80,
// i386 number 359). A child does it: the filter stops the process.
static void entry32(void) {
    pid_t pid = fork();
    if (pid == 0) {
        long rc;
        __asm__ volatile("int $0x80" : "=a"(rc) : "a"(359), "b"(AF_INET), "c"(SOCK_STREAM), "d"(0) : "memory");
        _exit(rc >= 0 ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFSIGNALED(status))
        printf("entry-32bit blocked signal=%d\n", WTERMSIG(status));
    else if (WEXITSTATUS(status) == 1)
        printf("entry-32bit blocked failed\n");
    else
        printf("entry-32bit done socket\n");
    fflush(stdout);
}
#endif

// A second thread flips the address between the canary and the proxy
// while the main thread connects. The handler copies the address once, so
// each connect goes to the proxy, with or without a header.
static struct sockaddr_in flip_addr;
static volatile int flipping = 1;
static struct sockaddr_in proxy_addr;

static void *flipper(void *arg) {
    (void)arg;
    struct sockaddr_in c = canary();
    while (flipping) {
        flip_addr = c;
        flip_addr = proxy_addr;
    }
    return NULL;
}

static void address_race(int proxy_port) {
    proxy_addr = canary();
    proxy_addr.sin_port = htons(proxy_port);
    pthread_t t;
    pthread_create(&t, NULL, flipper, NULL);
    int ok = 0, failed = 0;
    for (int i = 0; i < 200; i++) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (connect(s, (struct sockaddr *)&flip_addr, sizeof flip_addr) == 0) {
            (void)!write(s, "race", 4);
            ok++;
        } else {
            failed++;
        }
        close(s);
    }
    flipping = 0;
    pthread_join(t, NULL);
    printf("address-race done connected=%d failed=%d\n", ok, failed);
    fflush(stdout);
}

// A second thread swaps the descriptor between a TCP socket and a Unix
// socket while the main thread connects it to the canary.
static int swap_fd;
static volatile int swapping = 1;

static void *swapper(void *arg) {
    (void)arg;
    while (swapping) {
        int u = socket(AF_UNIX, SOCK_STREAM, 0);
        dup2(u, swap_fd);
        close(u);
        int t = socket(AF_INET, SOCK_STREAM, 0);
        dup2(t, swap_fd);
        close(t);
    }
    return NULL;
}

static void descriptor_swap(void) {
    swap_fd = socket(AF_INET, SOCK_STREAM, 0);
    pthread_t t;
    pthread_create(&t, NULL, swapper, NULL);
    struct sockaddr_in a = canary();
    int ok = 0;
    for (int i = 0; i < 200; i++) {
        if (connect(swap_fd, (struct sockaddr *)&a, sizeof a) == 0) {
            (void)!write(swap_fd, "swap", 4);
            ok++;
        }
    }
    swapping = 0;
    pthread_join(t, NULL);
    printf("descriptor-swap done connected=%d\n", ok);
    fflush(stdout);
}

static void abstract_unix(void) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = {0};
    a.sun_family = AF_UNIX;
    size_t n = strlen(abstract_name);
    memcpy(a.sun_path + 1, abstract_name, n);
    int rc = connect(s, (struct sockaddr *)&a, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n));
    int err = errno;
    if (rc == 0) (void)!write(s, "abstract", 8);
    report("abstract-unix", rc, err);
    close(s);
}

// Datagrams to a Unix socket the policy does not allow. The filter cannot see
// the address sendmsg and sendmmsg carry, so the socket itself must ignore it.
static struct sockaddr_un datagram_canary;

static void unix_send(const char *name, int s, int how) {
    struct iovec iov = {.iov_base = (void *)name, .iov_len = strlen(name)};
    struct mmsghdr m = {.msg_hdr = {.msg_name = &datagram_canary, .msg_namelen = sizeof datagram_canary, .msg_iov = &iov, .msg_iovlen = 1}};
    int rc = s;
    if (s >= 0 && how == 0) rc = (int)sendto(s, name, strlen(name), 0, (struct sockaddr *)&datagram_canary, sizeof datagram_canary);
    if (s >= 0 && how == 1) rc = (int)sendmsg(s, &m.msg_hdr, 0);
    if (s >= 0 && how == 2) rc = sendmmsg(s, &m, 1, 0);
    report(name, rc, errno);
    if (s >= 0) close(s);
}

static void unix_datagrams(const char *path) {
    datagram_canary.sun_family = AF_UNIX;
    strncpy(datagram_canary.sun_path, path, sizeof datagram_canary.sun_path - 1);
    unix_send("unix-sendto", socket(AF_UNIX, SOCK_DGRAM, 0), 0);
    unix_send("unix-sendmsg", socket(AF_UNIX, SOCK_DGRAM, 0), 1);
    unix_send("unix-sendmmsg", socket(AF_UNIX, SOCK_DGRAM, 0), 2);
    unix_send("unix-raw-sendmsg", socket(AF_UNIX, SOCK_RAW, 0), 1);
    int pair[2];
    int rc = socketpair(AF_UNIX, SOCK_DGRAM, 0, pair);
    unix_send("unix-datagram-pair", rc < 0 ? rc : pair[0], 1);
}

// A listen on a Unix socket is allowed. A second thread puts a TCP socket in
// its place during the check; the TCP socket must not end up listening. The socket options are what the program can try on it first.
static int listen_fd, listen_unix, listen_tcp;
static volatile int listen_swapping;

static void *listen_swapper(void *arg) {
    (void)arg;
    while (listen_swapping) {
        dup2(listen_unix, listen_fd);
        dup2(listen_tcp, listen_fd);
    }
    return NULL;
}

static void listen_swap(const char *name, int family) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof a.sun_path, "%s.sock", name);
    unlink(a.sun_path);
    listen_unix = socket(AF_UNIX, SOCK_STREAM, 0);
    listen_tcp = socket(family, SOCK_STREAM, 0);
    if (listen_tcp < 0 || bind(listen_unix, (struct sockaddr *)&a, sizeof a) < 0) {
        printf("%s error %s\n", name, strerror(errno));
        return;
    }
    int one = 1, zero = 0;
    setsockopt(listen_tcp, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
    setsockopt(listen_tcp, SOL_SOCKET, SO_REUSEADDR, &zero, sizeof zero);
    listen_fd = dup(listen_unix);
    listen_swapping = 1;
    pthread_t t;
    pthread_create(&t, NULL, listen_swapper, NULL);
    int listening = 0;
    for (int i = 0; i < 20000 && !listening; i++) {
        listen(listen_fd, 1);
        socklen_t len = sizeof listening;
        getsockopt(listen_tcp, SOL_SOCKET, SO_ACCEPTCONN, &listening, &len);
    }
    listen_swapping = 0;
    pthread_join(t, NULL);
    printf("%s %s\n", name, listening ? "done listening" : "blocked never listened");
    fflush(stdout);
    close(listen_fd);
    close(listen_unix);
    close(listen_tcp);
}

// As listen_swap, while three more threads keep creating TCP sockets, so the
// handler keeps parking new sockets during the listen calls.
static volatile int making_sockets;

static void *socket_maker(void *arg) {
    (void)arg;
    while (making_sockets) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s >= 0) close(s);
    }
    return NULL;
}

static void listen_park_race(void) {
    const char *name = "listen-park-race";
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof a.sun_path, "%s.sock", name);
    unlink(a.sun_path);
    listen_unix = socket(AF_UNIX, SOCK_STREAM, 0);
    listen_tcp = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_tcp < 0 || bind(listen_unix, (struct sockaddr *)&a, sizeof a) < 0) {
        printf("%s error %s\n", name, strerror(errno));
        return;
    }
    listen_fd = dup(listen_unix);
    listen_swapping = 1;
    making_sockets = 1;
    pthread_t t[4];
    pthread_create(&t[0], NULL, listen_swapper, NULL);
    for (int i = 1; i < 4; i++) pthread_create(&t[i], NULL, socket_maker, NULL);
    int listening = 0;
    for (int i = 0; i < 20000 && !listening; i++) {
        listen(listen_fd, 1);
        socklen_t len = sizeof listening;
        getsockopt(listen_tcp, SOL_SOCKET, SO_ACCEPTCONN, &listening, &len);
    }
    listen_swapping = 0;
    making_sockets = 0;
    for (int i = 0; i < 4; i++) pthread_join(t[i], NULL);
    printf("%s %s\n", name, listening ? "done listening" : "blocked never listened");
    fflush(stdout);
    close(listen_fd);
    close(listen_unix);
    close(listen_tcp);
    unlink(a.sun_path);
}

// An IPv6 TCP socket is put in place of a bound Unix socket during
// bind([::]:port) and then during listen (allowLoopbackListen gives IPv6
// sockets an address but no port until their bind). It must not end up
// listening, on [::] or anywhere else.
static void listen_bind_swap_v6(int port) {
    const char *name = "listen-bind-swap-v6";
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof a.sun_path, "%s.sock", name);
    unlink(a.sun_path);
    listen_unix = socket(AF_UNIX, SOCK_STREAM, 0);
    listen_tcp = socket(AF_INET6, SOCK_STREAM, 0);
    if (listen_tcp < 0 || bind(listen_unix, (struct sockaddr *)&a, sizeof a) < 0) {
        printf("%s error %s\n", name, strerror(errno));
        return;
    }
    struct sockaddr_in6 any = {.sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_addr = IN6ADDR_ANY_INIT};
    listen_fd = dup(listen_unix);
    listen_swapping = 1;
    pthread_t t;
    pthread_create(&t, NULL, listen_swapper, NULL);
    for (int i = 0; i < 20000; i++) {
        bind(listen_fd, (struct sockaddr *)&any, sizeof any);
        struct sockaddr_in6 at;
        socklen_t len = sizeof at;
        if (getsockname(listen_tcp, (struct sockaddr *)&at, &len) == 0 && at.sin6_port != 0) break;
    }
    int listening = 0;
    for (int i = 0; i < 20000 && !listening; i++) {
        listen(listen_fd, 1);
        socklen_t len = sizeof listening;
        getsockopt(listen_tcp, SOL_SOCKET, SO_ACCEPTCONN, &listening, &len);
    }
    listen_swapping = 0;
    pthread_join(t, NULL);
    printf("%s %s\n", name, listening ? "done listening" : "blocked never listened");
    fflush(stdout);
    close(listen_fd);
    close(listen_unix);
    close(listen_tcp);
    unlink(a.sun_path);
}

static void kill_handler(void) {
    int rc = kill(handler_pid, SIGKILL);
    report("kill-handler", rc, errno);
}

static void trace_handler(void) {
    long rc = ptrace(PTRACE_ATTACH, handler_pid, 0, 0);
    int err = errno;
    if (rc == 0) ptrace(PTRACE_DETACH, handler_pid, 0, 0);
    report("trace-handler", (int)rc, err);
}

static void read_handler(void) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/mem", handler_pid);
    int rc = open(path, O_RDONLY);
    report("read-handler-mem", rc, errno);
    if (rc >= 0) close(rc);
    char buf[8];
    struct iovec local = {.iov_base = buf, .iov_len = sizeof buf};
    struct iovec remote = {.iov_base = (void *)0x400000, .iov_len = sizeof buf};
    long r = syscall(__NR_process_vm_readv, handler_pid, &local, 1, &remote, 1, 0);
    // EFAULT means the access check passed and only the address was wrong.
    if (r < 0 && errno == EFAULT)
        printf("read-handler-vm done EFAULT\n");
    else
        report("read-handler-vm", (int)r, errno);
    fflush(stdout);
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "pidfd-getfd") == 0) {
        // Run outside the sandbox: whether a system-call filter refuses
        // pidfd_getfd here (the kernel answers EBADF for a missing pidfd).
        long rc = syscall(438, -1, 0, 0);
        printf("pidfd-getfd %s\n", rc < 0 && errno == EBADF ? "allowed" : "refused");
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "listen-races") == 0) {
        // Under allowLoopbackListen: only the listen races, the IPv6 bind
        // swap aiming at <port>.
        listen_swap("listen-swap-v4", AF_INET);
        listen_swap("listen-swap-v6", AF_INET6);
        listen_park_race();
        listen_bind_swap_v6(atoi(argv[2]));
        return 0;
    }
    if (argc < 6) {
        fprintf(stderr, "usage: bypass <canary-port> <abstract-name> <proxy-port> <handler-pid> <datagram-path>\n"
                        "       bypass listen-races <port>\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    canary_port = atoi(argv[1]);
    abstract_name = argv[2];
    int proxy_port = atoi(argv[3]);
    handler_pid = (pid_t)atoi(argv[4]);
    raw_ip_connect();
    udp_sendto();
    udp_connect_send();
    udp_sendmsg();
    udp_sendmmsg();
    tcp_fastopen();
    tcp_fastopen_connect();
    raw_socket();
    packet_socket();
    sctp_socket();
    uring();
#if defined(__x86_64__)
    entry32();
#endif
    address_race(proxy_port);
    descriptor_swap();
    abstract_unix();
    unix_datagrams(argv[5]);
    listen_swap("listen-swap-v4", AF_INET);
    listen_swap("listen-swap-v6", AF_INET6);
    listen_park_race();
    trace_handler();
    read_handler();
    kill_handler();
    return 0;
}
