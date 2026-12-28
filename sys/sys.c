/* One short function for each call of Linux that Blood's library lacks.
 * Each returns a result of zero or more, or -1 with `errno` set. None keeps a pointer. */
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <netdb.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* A name that ends with a zero. `into` holds 4096 bytes. */
static int name_of(const uint8_t *name, uint64_t length, char *into) {
    if (length >= 4096) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (memchr(name, 0, length)) {
        errno = EINVAL;
        return -1;
    }
    memcpy(into, name, length);
    into[length] = 0;
    return 0;
}

int32_t bloodgate_fork(void) { return fork(); }

/* The next child that has ended, or 0. */
int32_t bloodgate_ended(int32_t *status) {
    pid_t child = waitpid(-1, status, WNOHANG);
    return child < 0 && errno == ECHILD ? 0 : child;
}

int32_t bloodgate_kill(int32_t process, int32_t signal) { return kill(process, signal); }

int32_t bloodgate_process(void) { return getpid(); }

int32_t bloodgate_parent(void) { return getppid(); }

uint32_t bloodgate_user(void) { return geteuid(); }

static void heard(sigset_t *set) {
    sigemptyset(set);
    sigaddset(set, SIGHUP);
    sigaddset(set, SIGINT);
    sigaddset(set, SIGQUIT);
    sigaddset(set, SIGUSR1);
    sigaddset(set, SIGUSR2);
    sigaddset(set, SIGTERM);
    sigaddset(set, SIGCHLD);
}

/* From now on these signals arrive at the descriptor that this returns. */
int32_t bloodgate_signals(void) {
    sigset_t set;
    heard(&set);
    signal(SIGPIPE, SIG_IGN);
    if (sigprocmask(SIG_BLOCK, &set, 0) < 0)
        return -1;
    return signalfd(-1, &set, SFD_CLOEXEC | SFD_NONBLOCK);
}

/* The next signal, or 0. */
int32_t bloodgate_signal(int32_t from) {
    struct signalfd_siginfo info;
    ssize_t length = read(from, &info, sizeof info);
    if (length < 0)
        return errno == EAGAIN || errno == EINTR ? 0 : -1;
    return length == sizeof info ? (int32_t)info.ssi_signo : 0;
}

/* A worker hears about everything from its keeper, so signals for the whole group pass it by. */
int32_t bloodgate_deaf(void) {
    sigset_t set;
    heard(&set);
    signal(SIGHUP, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGUSR1, SIG_IGN);
    signal(SIGUSR2, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    return sigprocmask(SIG_UNBLOCK, &set, 0);
}

/* Two ends of a line that keeps messages apart. */
int32_t bloodgate_line(int32_t *one, int32_t *other) {
    int ends[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, ends) < 0)
        return -1;
    *one = ends[0];
    *other = ends[1];
    return 0;
}

/* Sends a word, and a descriptor with it unless that is negative. */
int32_t bloodgate_tell(int32_t line, uint64_t word, int32_t with) {
    struct iovec part = {&word, sizeof word};
    union {
        struct cmsghdr head;
        char room[CMSG_SPACE(sizeof(int))];
    } extra;
    struct msghdr message = {.msg_iov = &part, .msg_iovlen = 1};
    memset(&extra, 0, sizeof extra);
    if (with >= 0) {
        message.msg_control = extra.room;
        message.msg_controllen = sizeof extra.room;
        extra.head.cmsg_level = SOL_SOCKET;
        extra.head.cmsg_type = SCM_RIGHTS;
        extra.head.cmsg_len = CMSG_LEN(sizeof with);
        memcpy(CMSG_DATA(&extra.head), &with, sizeof with);
    }
    return sendmsg(line, &message, MSG_NOSIGNAL) < 0 ? -1 : 0;
}

/* 1 with a word and perhaps a descriptor, 0 when the other end is gone. */
int32_t bloodgate_hear(int32_t line, uint64_t *word, int32_t *with) {
    struct iovec part = {word, sizeof *word};
    union {
        struct cmsghdr head;
        char room[CMSG_SPACE(sizeof(int))];
    } extra;
    struct msghdr message = {.msg_iov = &part, .msg_iovlen = 1, .msg_control = extra.room, .msg_controllen = sizeof extra.room};
    *with = -1;
    ssize_t length = recvmsg(line, &message, MSG_CMSG_CLOEXEC);
    if (length < 0)
        return -1;
    struct cmsghdr *head = CMSG_FIRSTHDR(&message);
    if (head && head->cmsg_level == SOL_SOCKET && head->cmsg_type == SCM_RIGHTS)
        memcpy(with, CMSG_DATA(head), sizeof *with);
    return length == sizeof *word;
}

/* Opens a name in a folder. `ways` are the bits of `sys.Way`. */
int32_t bloodgate_open(int32_t folder, const uint8_t *name, uint64_t length, uint32_t ways) {
    char text[4096];
    int flags = O_CLOEXEC | O_NOCTTY;
    if (name_of(name, length, text) < 0)
        return -1;
    if (ways & 1)
        flags |= O_PATH;
    else if (ways & 2)
        flags |= O_WRONLY | O_CREAT | O_APPEND;
    else
        flags |= O_RDONLY | O_NONBLOCK;
    if (ways & 4)
        flags |= O_NOFOLLOW;
    if (ways & 8)
        flags |= O_DIRECTORY;
    return openat(folder < 0 ? AT_FDCWD : folder, text, flags, 0644);
}

struct bloodgate_status {
    uint64_t device, inode, size;
    int64_t modified, modified_ns, changed, changed_ns;
    uint32_t mode, user, group, pad;
};

static int32_t told(int result, const struct stat *from, struct bloodgate_status *to) {
    if (result < 0)
        return -1;
    to->device = from->st_dev;
    to->inode = from->st_ino;
    to->size = (uint64_t)from->st_size;
    to->modified = from->st_mtim.tv_sec;
    to->modified_ns = from->st_mtim.tv_nsec;
    to->changed = from->st_ctim.tv_sec;
    to->changed_ns = from->st_ctim.tv_nsec;
    to->mode = from->st_mode;
    to->user = from->st_uid;
    to->group = from->st_gid;
    to->pad = 0;
    return 0;
}

int32_t bloodgate_status(int32_t of, struct bloodgate_status *to) {
    struct stat found;
    return told(fstat(of, &found), &found, to);
}

int32_t bloodgate_status_at(int32_t folder, const uint8_t *name, uint64_t length, int32_t follows, struct bloodgate_status *to) {
    char text[4096];
    struct stat found;
    if (name_of(name, length, text) < 0)
        return -1;
    return told(fstatat(folder < 0 ? AT_FDCWD : folder, text, &found, follows ? 0 : AT_SYMLINK_NOFOLLOW), &found, to);
}

int64_t bloodgate_entries(int32_t folder, uint8_t *into, uint64_t room) { return syscall(SYS_getdents64, folder, into, room); }

int64_t bloodgate_write(int32_t to, const uint8_t *bytes, uint64_t length) { return write(to, bytes, length); }

int64_t bloodgate_read_at(int32_t from, uint8_t *into, uint64_t room, uint64_t at) { return pread(from, into, room, (off_t)at); }

int32_t bloodgate_close(int32_t what) { return close(what); }

/* `to` becomes another number of what `from` is. */
int32_t bloodgate_instead(int32_t from, int32_t to) { return dup3(from, to, O_CLOEXEC); }

/* The address at one end of a connection: 4 or 6, or 0 for one without an address. */
int32_t bloodgate_end(int32_t of, int32_t is_other, uint8_t *address, uint64_t room, uint32_t *port) {
    struct sockaddr_storage found;
    socklen_t length = sizeof found;
    if (room < 16) {
        errno = EINVAL;
        return -1;
    }
    if ((is_other ? getpeername : getsockname)(of, (struct sockaddr *)&found, &length) < 0)
        return -1;
    if (found.ss_family == AF_INET) {
        const struct sockaddr_in *four = (const struct sockaddr_in *)&found;
        memcpy(address, &four->sin_addr, 4);
        *port = ntohs(four->sin_port);
        return 4;
    }
    if (found.ss_family == AF_INET6) {
        const struct sockaddr_in6 *six = (const struct sockaddr_in6 *)&found;
        memcpy(address, &six->sin6_addr, 16);
        *port = ntohs(six->sin6_port);
        return 6;
    }
    return 0;
}

/* This process becomes that user, and can never get other rights again. */
int32_t bloodgate_become(uint32_t user, const uint32_t *groups, uint64_t count) {
    gid_t list[64];
    if (count == 0 || count > 64) {
        errno = EINVAL;
        return -1;
    }
    for (uint64_t i = 0; i < count; i++)
        list[i] = groups[i];
    if (setgroups(count, list) < 0 || setresgid(list[0], list[0], list[0]) < 0 || setresuid(user, user, user) < 0)
        return -1;
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
}

/* Relative names start in this folder from now on. */
int32_t bloodgate_enter(const uint8_t *name, uint64_t length) {
    char text[4096];
    return name_of(name, length, text) < 0 ? -1 : chdir(text);
}

/* Allows as many open files as the system lets this process have. Returns how many. */
int64_t bloodgate_room(void) {
    struct rlimit limit;
    if (getrlimit(RLIMIT_NOFILE, &limit) < 0)
        return -1;
    limit.rlim_cur = limit.rlim_max;
    if (setrlimit(RLIMIT_NOFILE, &limit) < 0)
        return -1;
    return limit.rlim_cur > INT32_MAX ? INT32_MAX : (int64_t)limit.rlim_cur;
}

/* Ends this process at once. */
int32_t bloodgate_leave(int32_t with) { _exit(with); }

/* Asks the system for the addresses of a name. Each takes 17 bytes of `into`: 4 or 6, and the address. Returns how many there are. */
int64_t bloodgate_addresses(const uint8_t *name, uint64_t length, uint8_t *into, uint64_t room) {
    char text[4096];
    struct addrinfo wanted = {.ai_socktype = SOCK_STREAM}, *all = 0;
    if (name_of(name, length, text) < 0)
        return -1;
    if (getaddrinfo(text, 0, &wanted, &all)) {
        errno = ENOENT;
        return -1;
    }
    int64_t count = 0;
    for (struct addrinfo *one = all; one && (uint64_t)(count + 1) * 17 <= room; one = one->ai_next) {
        uint8_t *to = into + count * 17;
        if (one->ai_family == AF_INET) {
            to[0] = 4;
            memcpy(to + 1, &((struct sockaddr_in *)one->ai_addr)->sin_addr, 4);
        } else if (one->ai_family == AF_INET6) {
            to[0] = 6;
            memcpy(to + 1, &((struct sockaddr_in6 *)one->ai_addr)->sin6_addr, 16);
        } else {
            continue;
        }
        count++;
    }
    freeaddrinfo(all);
    return count;
}
