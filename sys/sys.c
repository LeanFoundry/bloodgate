/* One short function for each call of Linux that Blood's library lacks.
 * Each returns a result of zero or more, or -1 with `errno` set. None keeps a pointer. */
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif
#include <string.h>
#include <netdb.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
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

/* Sends these bytes, and a descriptor with them unless that is negative. */
int32_t bloodgate_hand(int32_t line, int32_t with, const uint8_t *bytes, uint64_t length) {
    struct iovec part = {(void *)bytes, length};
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

/* How many bytes have come, perhaps with a descriptor, or 0 when the other end is gone. */
int64_t bloodgate_take(int32_t line, int32_t *with, uint8_t *room, uint64_t length) {
    struct iovec part = {room, length};
    union {
        struct cmsghdr head;
        char room[CMSG_SPACE(sizeof(int))];
    } extra;
    struct msghdr message = {.msg_iov = &part, .msg_iovlen = 1, .msg_control = extra.room, .msg_controllen = sizeof extra.room};
    *with = -1;
    ssize_t came = recvmsg(line, &message, MSG_CMSG_CLOEXEC);
    if (came < 0)
        return -1;
    struct cmsghdr *head = CMSG_FIRSTHDR(&message);
    if (head && head->cmsg_level == SOL_SOCKET && head->cmsg_type == SCM_RIGHTS)
        memcpy(with, CMSG_DATA(head), sizeof *with);
    return came;
}

/* Sends a word, and a descriptor with it unless that is negative. */
int32_t bloodgate_tell(int32_t line, uint64_t word, int32_t with) { return bloodgate_hand(line, with, (const uint8_t *)&word, sizeof word); }

/* 1 with a word and perhaps a descriptor, 0 when the other end is gone. */
int32_t bloodgate_hear(int32_t line, uint64_t *word, int32_t *with) {
    int64_t came = bloodgate_take(line, with, (uint8_t *)word, sizeof *word);
    return came < 0 ? -1 : came == sizeof *word;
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

/* Another descriptor of the same file. */
int32_t bloodgate_again(int32_t what) { return fcntl(what, F_DUPFD_CLOEXEC, 0); }

/* Gives memory back to the system that nobody uses. */
int32_t bloodgate_trim(void) {
#ifdef __GLIBC__
    return malloc_trim(0);
#else
    return 0;
#endif
}

/* A new file in memory. */
int32_t bloodgate_memory(void) { return memfd_create("bloodgate", MFD_CLOEXEC); }

/* A new file in this folder that has no name, so it is gone with its descriptor. */
int32_t bloodgate_unnamed(const uint8_t *folder, uint64_t length) {
    char text[4096 + 16];
    if (name_of(folder, length, text) < 0)
        return -1;
    int file = open(text, O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
    if (file < 0) {
        if (errno != EOPNOTSUPP && errno != EISDIR && errno != ENOENT)
            return -1;
        /* Not every file system has such files. */
        memcpy(text + length, "/.held-XXXXXX", 14);
        file = mkostemp(text, O_CLOEXEC);
        if (file < 0)
            return -1;
        unlink(text);
    }
    /* The last tenth of a disk belongs to others. */
    struct statvfs about;
    if (fstatvfs(file, &about) == 0 && about.f_bavail <= about.f_blocks / 10) {
        close(file);
        errno = ENOSPC;
        return -1;
    }
    return file;
}

int64_t bloodgate_write_at(int32_t to, const uint8_t *bytes, uint64_t length, uint64_t at) { return pwrite(to, bytes, length, (off_t)at); }

/* A connection to a local socket. It never blocks: with no room in the line there, this fails. */
int32_t bloodgate_reach(const uint8_t *path, uint64_t length) {
    struct sockaddr_un to = {.sun_family = AF_UNIX};
    if (length == 0 || length >= sizeof to.sun_path) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(to.sun_path, path, length);
    int line = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (line < 0)
        return -1;
    if (connect(line, (struct sockaddr *)&to, sizeof to) < 0) {
        int code = errno;
        close(line);
        errno = code;
        return -1;
    }
    return line;
}

/* A local socket with a name and no file. Nothing is left behind, and it works where nothing can be written. */
static int32_t unfiled(const uint8_t *name, uint64_t length, struct sockaddr_un *to, socklen_t *size) {
    memset(to, 0, sizeof *to);
    to->sun_family = AF_UNIX;
    if (length == 0 || length >= sizeof to->sun_path) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(to->sun_path + 1, name, length);
    *size = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + length);
    return socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
}

static int32_t given_up(int line) {
    int code = errno;
    close(line);
    errno = code;
    return -1;
}

/* How long the other end may take for each part. Zero seconds are for ever. */
static int patience(int line, uint32_t seconds) {
    struct timeval time = {.tv_sec = seconds};
    return setsockopt(line, SOL_SOCKET, SO_RCVTIMEO, &time, sizeof time) | setsockopt(line, SOL_SOCKET, SO_SNDTIMEO, &time, sizeof time);
}

/* Confirms at once what has come. An application that writes in small pieces holds back the next one until then, and the kernel would
   wait 40 ms for something to send along. */
int32_t bloodgate_confirm(int32_t line) {
    int yes = 1;
    return setsockopt(line, IPPROTO_TCP, TCP_QUICKACK, &yes, sizeof yes);
}

/* Where a server hears what its operator wants. */
int32_t bloodgate_office(const uint8_t *name, uint64_t length) {
    struct sockaddr_un to;
    socklen_t size;
    int line = unfiled(name, length, &to, &size);
    if (line < 0)
        return -1;
    if (bind(line, (struct sockaddr *)&to, size) < 0 || listen(line, 16) < 0 || fcntl(line, F_SETFL, O_NONBLOCK) < 0)
        return given_up(line);
    return line;
}

/* The next one who wants something: root, or the user of the server. EPERM if it was somebody else. */
int32_t bloodgate_caller(int32_t office, uint32_t seconds) {
    struct ucred who;
    socklen_t size = sizeof who;
    int line = accept4(office, 0, 0, SOCK_CLOEXEC);
    if (line < 0)
        return -1;
    if (getsockopt(line, SOL_SOCKET, SO_PEERCRED, &who, &size) < 0 || patience(line, seconds) < 0)
        return given_up(line);
    if (who.uid != 0 && who.uid != geteuid()) {
        errno = EPERM;
        return given_up(line);
    }
    return line;
}

/* Reaches the office of a process. EPERM if another process has taken the name, or somebody else's does. */
int32_t bloodgate_call(const uint8_t *name, uint64_t length, int32_t process, uint32_t seconds) {
    struct sockaddr_un to;
    struct ucred who;
    socklen_t size, room = sizeof who;
    int line = unfiled(name, length, &to, &size);
    if (line < 0)
        return -1;
    if (patience(line, seconds) < 0 || connect(line, (struct sockaddr *)&to, size) < 0 ||
        getsockopt(line, SOL_SOCKET, SO_PEERCRED, &who, &room) < 0)
        return given_up(line);
    if (who.pid != process || (geteuid() != 0 && who.uid != 0 && who.uid != geteuid())) {
        errno = EPERM;
        return given_up(line);
    }
    return line;
}

/* Waits for the next bytes. 0 at the end. */
int64_t bloodgate_read(int32_t from, uint8_t *into, uint64_t room) { return read(from, into, room); }

/* What waits at a socket, which stays there. -1: nothing yet, -2: it is gone. 0 at the end. */
int64_t bloodgate_look(int32_t from, uint8_t *into, uint64_t room) {
    ssize_t n = recv(from, into, room, MSG_PEEK | MSG_DONTWAIT);
    return n >= 0 ? n : errno == EAGAIN || errno == EINTR ? -1 : -2;
}

/* From now on, the others go first. */
int32_t bloodgate_yield(void) { return setpriority(PRIO_PROCESS, 0, 10); }

/* Closes everything but the first three descriptors and this one. */
int32_t bloodgate_only(int32_t keep) {
    if (keep > 3 && syscall(SYS_close_range, 3u, (unsigned)keep - 1, 0u) < 0)
        return -1;
    return (int32_t)syscall(SYS_close_range, (unsigned)keep + 1, ~0u, 0u);
}

/* Counters that all processes share which are forked after `bloodgate_share`. A place belongs to a key while something is known about
 * it. Whoever changes a place holds the lock of its row, for a few instructions. */
struct place {
    uint64_t key, last;
    uint32_t count, open;
};
#define ROW 8
struct row {
    uint32_t lock;
    uint32_t pad;
    struct place places[ROW];
};
static struct row *rows;
static uint64_t row_count;

/* Memory that all processes share which are forked from now on. It is a file, so that the next program can go on with it. */
static void *shared(uint64_t size, int *file) {
    int own = memfd_create("bloodgate-shared", MFD_CLOEXEC);
    if (own < 0)
        return 0;
    void *all = ftruncate(own, (off_t)size) < 0 ? MAP_FAILED : mmap(0, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_NORESERVE, own, 0);
    if (all == MAP_FAILED) {
        int code = errno;
        close(own);
        errno = code;
        return 0;
    }
    *file = own;
    return all;
}

/* The files of the four parts: limits, facts, lines and numbers. */
#define PARTS 4
static int files[PARTS] = {-1, -1, -1, -1};

int32_t bloodgate_share(uint64_t count) {
    /* Whoever has forked keeps the counters of before, so that a new configuration forgets nothing. */
    if (rows)
        return 0;
    void *all = shared(count * sizeof(struct row), &files[0]);
    if (!all)
        return -1;
    rows = all;
    row_count = count;
    return 0;
}

static struct row *take(uint64_t key) {
    struct row *row = &rows[key % row_count];
    for (uint32_t n = 0; __atomic_exchange_n(&row->lock, 1, __ATOMIC_ACQUIRE); n++) {
        /* A worker that was killed in here never gives it back. Nobody else holds it for so long. */
        if (n > 1000)
            break;
        if (n > 20)
            sched_yield();
    }
    return row;
}

static void give(struct row *row) { __atomic_store_n(&row->lock, 0, __ATOMIC_RELEASE); }

/* What is left of a count in thousandths, at a rate of thousandths in a second. */
static uint64_t left_of(const struct place *place, uint64_t rate, uint64_t now) {
    uint64_t gone = now > place->last ? (now - place->last) * rate / 1000 : 0;
    return place->count > gone ? place->count - gone : 0;
}

/* The place of a key, or the one that knows least. */
static struct place *place_of(struct row *row, uint64_t key, uint64_t rate, uint64_t now) {
    struct place *best = 0;
    uint64_t least = UINT64_MAX;
    for (int n = 0; n < ROW; n++) {
        struct place *place = &row->places[n];
        if (place->key == key)
            return place;
        uint64_t known = place->key ? ((uint64_t)place->open << 32) + left_of(place, rate, now) + 1 : 0;
        if (known < least) {
            least = known;
            best = place;
        }
    }
    *best = (struct place){.key = key, .last = now};
    return best;
}

/* Another request. -1: too many. Otherwise so many milliseconds until it is its turn. */
int64_t bloodgate_count(uint64_t key, uint64_t rate, uint32_t burst, uint32_t waiting, uint64_t now) {
    if (!rows || !rate)
        return 0;
    struct row *row = take(key);
    struct place *place = place_of(row, key, rate, now);
    uint64_t before = left_of(place, rate, now), most = (uint64_t)burst * 1000;
    int64_t result = -1;
    if (before <= most) {
        uint64_t free = (uint64_t)(burst - (waiting < burst ? waiting : burst)) * 1000;
        place->last = now;
        place->count = (uint32_t)(before + 1000 > UINT32_MAX ? UINT32_MAX : before + 1000);
        result = before > free ? (int64_t)((before - free) * 1000 / rate) : 0;
    }
    give(row);
    return result;
}

/* One that counts only if it ends badly. 1: it may go on, and holds a place if it wants one. 0: others hold all places. -1: too many. */
int32_t bloodgate_attempt(uint64_t key, uint64_t rate, uint32_t most, int32_t holds, uint64_t now) {
    if (!rows)
        return 1;
    struct row *row = take(key);
    struct place *place = place_of(row, key, rate, now);
    uint64_t all = (uint64_t)(most ? most : 1) * 1000, before = left_of(place, rate, now);
    uint64_t free = (all > before ? all - before : 0) / 1000;
    int32_t result = free == 0 ? -1 : !holds ? 1 : free <= place->open ? 0 : 1;
    if (holds && result == 1)
        place->open++;
    give(row);
    return result;
}

/* How it has ended. */
int32_t bloodgate_judge(uint64_t key, uint64_t rate, int32_t is_bad, int32_t held, uint64_t came) {
    if (!rows)
        return 0;
    struct row *row = take(key);
    struct place *place = place_of(row, key, rate, came);
    if (held && place->open)
        place->open--;
    if (is_bad) {
        uint64_t left = left_of(place, rate, came), top = rate * 3600 > 1000 ? rate * 3600 : 1000;
        if (top < left)
            top = left;
        uint64_t next = left + 1000 < top ? left + 1000 : top;
        place->count = (uint32_t)(next > UINT32_MAX ? UINT32_MAX : next);
        if (came > place->last)
            place->last = came;
    }
    give(row);
    return 0;
}

/* One more of something that is open, if there are fewer than `most`. 1 if so. */
int32_t bloodgate_open_one(uint64_t key, uint32_t most) {
    if (!rows)
        return 1;
    struct row *row = take(key);
    struct place *place = place_of(row, key, 0, 0);
    int32_t result = place->open < most;
    place->open += (uint32_t)result;
    give(row);
    return result;
}

int32_t bloodgate_close_one(uint64_t key) {
    if (!rows)
        return 0;
    struct row *row = take(key);
    struct place *place = place_of(row, key, 0, 0);
    if (place->open)
        place->open--;
    if (!place->open && !place->count)
        place->key = 0;
    give(row);
    return 0;
}

/* What is known about applications, in memory that all workers share. What the facts mean is decided elsewhere. */
#define SLOTS 16384
#define SEATS 256
#define FACTS 10
#define BUSY 0
#define KEPT 1
struct slot {
    uint64_t key, round;
    uint64_t facts[FACTS];
    uint32_t lock, length;
    uint8_t text[240];
    /* How much of what is busy each worker has. It is taken off if the worker falls. */
    uint32_t seats[SEATS];
};
static struct slot *slots;
/* The first one is no slot: it says how many are in use, and counts the configurations. */
static int32_t own_seat = SEATS - 1;

static void hold(uint32_t *lock) {
    for (uint32_t n = 0; __atomic_exchange_n(lock, 1, __ATOMIC_ACQUIRE); n++) {
        if (n > 1000)
            break;
        if (n > 20)
            sched_yield();
    }
}

static void loose(uint32_t *lock) { __atomic_store_n(lock, 0, __ATOMIC_RELEASE); }

static struct slot *slot_at(int32_t number) { return slots && number > 0 && number < SLOTS ? &slots[number] : 0; }

/* Requests that wait while all applications of a group are at their limit. The slot of the group says how many there are, who is first and
 * who is last. All lines have the same lock, which is held for a few steps. */
#define LENGTH KEPT
#define FIRST 2
#define LAST 3
#define PLACES 65536
#define ANY (1ull << 63)
struct waiting {
    uint64_t ticket;
    /* `own` is the slot of the only application that it waits for. With 0 it takes any. */
    int32_t line, own;
    uint32_t seat, before, next;
};
static struct lines {
    uint32_t holder, used, vacant;
    uint64_t last;
    struct waiting all[PLACES];
} *lines;
/* Wakes the worker with this seat. */
static int bells[SEATS];
static uint32_t bell_count;

static void hold_lines(void) {
    uint32_t own = (uint32_t)getpid();
    for (uint32_t n = 1;; n++) {
        uint32_t holder = 0;
        if (__atomic_compare_exchange_n(&lines->holder, &holder, own, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return;
        if (n > 20)
            sched_yield();
        if (n % 1000 || holder == 0 || !(kill((pid_t)holder, 0) < 0 && errno == ESRCH))
            continue;
        /* It has died in the middle of a change. Whoever waits begins again. */
        if (__atomic_compare_exchange_n(&lines->holder, &holder, own, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            for (uint32_t at = 1; at <= lines->used; at++) {
                if (lines->all[at].ticket)
                    memset(&slots[lines->all[at].line].facts[LENGTH], 0, 3 * sizeof(uint64_t));
                lines->all[at].ticket = 0;
            }
            lines->used = lines->vacant = 0;
            return;
        }
    }
}

static void loose_lines(void) { __atomic_store_n(&lines->holder, 0, __ATOMIC_RELEASE); }

static void ring(uint32_t seat) {
    uint64_t one = 1;
    if (seat < bell_count && write(bells[seat], &one, sizeof one) < 0) {
        /* It rings already. */
    }
}

static struct waiting *place_with(uint64_t ticket) {
    struct waiting *w = &lines->all[ticket % PLACES];
    return ticket && w->ticket == ticket ? w : 0;
}

/* What is wanted by those from the first one up to this place. */
struct front {
    uint32_t count;
    int32_t takes_any, wanted[64];
};

static int wants(const struct front *front, int32_t own) {
    for (uint32_t n = 0; n < front->count; n++)
        if (front->wanted[n] == own)
            return 1;
    return front->count == 64;
}

/* Whether nobody there would take the room that this one waits for. */
static int leaves(const struct front *front, int32_t own) { return !front->takes_any && !(own && wants(front, own)); }

static void add_to(struct front *front, int32_t own) {
    if (!own)
        front->takes_any = 1;
    else if (!wants(front, own))
        front->wanted[front->count++] = own;
}

static void front_of(struct front *front, int32_t line, const struct waiting *end) {
    front->count = 0;
    front->takes_any = 0;
    for (uint32_t at = (uint32_t)slots[line].facts[FIRST]; at && &lines->all[at] != end && !front->takes_any; at = lines->all[at].next)
        add_to(front, lines->all[at].own);
}

/* So many workers can be woken by all that are forked from now on. */
int32_t bloodgate_bells(uint32_t count) {
    for (; bell_count < count && bell_count < SEATS; bell_count++) {
        int bell = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (bell < 0)
            return -1;
        bells[bell_count] = bell;
    }
    return 0;
}

/* The bell of this worker, or -1. */
int32_t bloodgate_bell(void) { return (uint32_t)own_seat < bell_count ? bells[own_seat] : -1; }

/* Goes to the end of a line. The ticket for the place, or 0 if `most` wait already. */
uint64_t bloodgate_line_up(int32_t line, int32_t own, uint64_t most) {
    struct slot *s = slot_at(line);
    if (!s)
        return 0;
    uint64_t ticket = 0;
    hold_lines();
    uint32_t at = lines->vacant;
    if (s->facts[LENGTH] < most && (at || lines->used + 1 < PLACES)) {
        if (at)
            lines->vacant = lines->all[at].next;
        else
            at = ++lines->used;
        ticket = ++lines->last * PLACES + at;
        uint32_t last = (uint32_t)s->facts[LAST];
        lines->all[at] = (struct waiting){.ticket = ticket, .line = line, .own = own > 0 ? own : 0, .seat = (uint32_t)own_seat, .before = last};
        if (last)
            lines->all[last].next = at;
        else
            s->facts[FIRST] = at;
        s->facts[LAST] = at;
        __atomic_add_fetch(&s->facts[LENGTH], 1, __ATOMIC_SEQ_CST);
    }
    loose_lines();
    return ticket;
}

/* What those wait for who are in front of this place, or in the whole line without a ticket: a bit for each of these applications, and the
 * highest one if somebody takes any. From now on the place waits for `own`. */
uint64_t bloodgate_ahead(int32_t line, uint64_t ticket, int32_t own, const int32_t *members, uint64_t count) {
    struct slot *s = slot_at(line);
    if (!s || !__atomic_load_n(&s->facts[LENGTH], __ATOMIC_SEQ_CST))
        return 0;
    struct front front = {0};
    hold_lines();
    struct waiting *place = place_with(ticket);
    if (place)
        place->own = own > 0 ? own : 0;
    if (place || !ticket)
        front_of(&front, line, place);
    loose_lines();
    uint64_t found = front.takes_any ? ANY : 0;
    for (uint64_t n = 0; n < count && n < 63 && front.count; n++)
        if (members[n] > 0 && wants(&front, members[n]))
            found |= 1ull << n;
    return found;
}

static void remove_place(struct waiting *w) {
    struct slot *s = &slots[w->line];
    if (w->before)
        lines->all[w->before].next = w->next;
    else
        s->facts[FIRST] = w->next;
    if (w->next)
        lines->all[w->next].before = w->before;
    else
        s->facts[LAST] = w->before;
    __atomic_sub_fetch(&s->facts[LENGTH], 1, __ATOMIC_SEQ_CST);
    w->ticket = 0;
    w->next = lines->vacant;
    lines->vacant = (uint32_t)(w - lines->all);
}

/* Gives a place back. */
int32_t bloodgate_step_out(uint64_t ticket) {
    if (!lines)
        return 0;
    struct front front;
    uint32_t called[65], count = 0;
    hold_lines();
    struct waiting *place = place_with(ticket);
    if (place) {
        int32_t line = place->line, own = place->own;
        front_of(&front, line, place);
        int was_first = leaves(&front, own);
        remove_place(place);
        /* It may have been called for room that it does not need, and there may be more room than for one. So everybody looks who has
           nobody in front for the same. */
        front.count = 0;
        front.takes_any = 0;
        for (uint32_t at = was_first ? (uint32_t)slots[line].facts[FIRST] : 0; at && !front.takes_any && count < 65; at = lines->all[at].next) {
            if (leaves(&front, lines->all[at].own))
                called[count++] = lines->all[at].seat;
            add_to(&front, lines->all[at].own);
        }
    }
    loose_lines();
    for (uint32_t n = 0; n < count; n++)
        ring(called[n]);
    return 0;
}

/* Has the first one look who can use room at this application. */
int32_t bloodgate_next_please(int32_t line, int32_t member) {
    struct slot *s = slot_at(line);
    if (!s || !__atomic_load_n(&s->facts[LENGTH], __ATOMIC_SEQ_CST))
        return 0;
    uint32_t seat = SEATS;
    hold_lines();
    for (uint32_t at = (uint32_t)s->facts[FIRST]; at && seat == SEATS; at = lines->all[at].next)
        if (!lines->all[at].own || lines->all[at].own == member)
            seat = lines->all[at].seat;
    loose_lines();
    ring(seat);
    return 0;
}

/* Another configuration begins. Processes that are forked later share all that is noted. */
int32_t bloodgate_slots(void) {
    if (!slots) {
        void *all = shared(SLOTS * sizeof(struct slot), &files[1]);
        if (!all)
            return -1;
        void *places = shared(sizeof(struct lines), &files[2]);
        if (!places) {
            munmap(all, SLOTS * sizeof(struct slot));
            close(files[1]);
            files[1] = -1;
            return -1;
        }
        lines = places;
        slots = all;
        slots[0].facts[0] = 1;
    }
    slots[0].round++;
    return 0;
}

/* The slot with this key, or a new one. One that the last two configurations did not have, and where nothing is left, is used again.
 * -1 if there is none. */
int32_t bloodgate_slot(uint64_t key) {
    if (!slots)
        return -1;
    int32_t found = -1;
    hold(&slots[0].lock);
    uint64_t used = slots[0].facts[0], round = slots[0].round;
    for (uint64_t n = 1; n < used; n++) {
        struct slot *s = &slots[n];
        if (s->key == key) {
            s->round = round;
            loose(&slots[0].lock);
            return (int32_t)n;
        }
        if (found < 0 && s->round + 2 < round && !s->facts[BUSY] && !s->facts[KEPT])
            found = (int32_t)n;
    }
    if (found < 0 && used < SLOTS) {
        found = (int32_t)used;
        slots[0].facts[0]++;
    }
    if (found > 0) {
        memset(&slots[found], 0, sizeof(struct slot));
        slots[found].key = key;
        slots[found].round = round;
    }
    loose(&slots[0].lock);
    return found;
}

uint64_t bloodgate_fact(int32_t slot, uint32_t which) {
    struct slot *s = slot_at(slot);
    return s && which < FACTS ? __atomic_load_n(&s->facts[which], __ATOMIC_SEQ_CST) : 0;
}

/* Gives back what it was before. */
uint64_t bloodgate_set_fact(int32_t slot, uint32_t which, uint64_t to) {
    struct slot *s = slot_at(slot);
    return s && which < FACTS ? __atomic_exchange_n(&s->facts[which], to, __ATOMIC_SEQ_CST) : 0;
}

/* Gives back what it is now. */
uint64_t bloodgate_add_fact(int32_t slot, uint32_t which, uint64_t more) {
    struct slot *s = slot_at(slot);
    return s && which < FACTS ? __atomic_add_fetch(&s->facts[which], more, __ATOMIC_SEQ_CST) : 0;
}

/* 1 if it was `from` and is `to` now. */
int32_t bloodgate_change_fact(int32_t slot, uint32_t which, uint64_t from, uint64_t to) {
    struct slot *s = slot_at(slot);
    return s && which < FACTS && __atomic_compare_exchange_n(&s->facts[which], &from, to, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

/* The place in the list of workers that this one has. */
int32_t bloodgate_sit(int32_t seat) {
    own_seat = seat >= 0 && seat < SEATS ? seat : SEATS - 1;
    return own_seat;
}

/* One more that is busy, if there are fewer than `most` or `most` is 0. 1 if so. */
int32_t bloodgate_begin(int32_t slot, uint32_t most) {
    struct slot *s = slot_at(slot);
    if (!s)
        return 1;
    uint64_t busy = __atomic_load_n(&s->facts[BUSY], __ATOMIC_SEQ_CST);
    do {
        if (most && busy >= most)
            return 0;
    } while (!__atomic_compare_exchange_n(&s->facts[BUSY], &busy, busy + 1, 1, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST));
    __atomic_add_fetch(&s->seats[own_seat], 1, __ATOMIC_RELAXED);
    return 1;
}

int32_t bloodgate_finish(int32_t slot) {
    struct slot *s = slot_at(slot);
    if (!s)
        return 0;
    __atomic_sub_fetch(&s->seats[own_seat], 1, __ATOMIC_RELAXED);
    __atomic_sub_fetch(&s->facts[BUSY], 1, __ATOMIC_SEQ_CST);
    return 0;
}

uint32_t bloodgate_busy_at(int32_t slot, int32_t seat) {
    struct slot *s = slot_at(slot);
    return s && seat >= 0 && seat < SEATS ? __atomic_load_n(&s->seats[seat], __ATOMIC_RELAXED) : 0;
}

/* Whoever had this seat is gone, and with it all that it was busy with. Says how much that was. */
int32_t bloodgate_vacate(int32_t seat) {
    int32_t left = 0;
    if (!slots || seat < 0 || seat >= SEATS)
        return 0;
    for (uint64_t n = 1; n < slots[0].facts[0]; n++) {
        uint32_t busy = __atomic_exchange_n(&slots[n].seats[seat], 0, __ATOMIC_SEQ_CST);
        if (busy)
            __atomic_sub_fetch(&slots[n].facts[BUSY], busy, __ATOMIC_SEQ_CST);
        left += (int32_t)busy;
    }
    hold_lines();
    for (uint32_t at = 1; at <= lines->used; at++)
        if (lines->all[at].ticket && lines->all[at].seat == (uint32_t)seat)
            remove_place(&lines->all[at]);
    loose_lines();
    return left;
}

/* Notes a text there, as much of it as there is room for. */
int32_t bloodgate_note(int32_t slot, const uint8_t *text, uint64_t length) {
    struct slot *s = slot_at(slot);
    if (!s)
        return 0;
    if (length > sizeof s->text)
        length = sizeof s->text;
    hold(&s->lock);
    memcpy(s->text, text, length);
    s->length = (uint32_t)length;
    loose(&s->lock);
    return 0;
}

int64_t bloodgate_noted(int32_t slot, uint8_t *into, uint64_t room) {
    struct slot *s = slot_at(slot);
    if (!s)
        return 0;
    hold(&s->lock);
    uint64_t length = s->length < room ? s->length : room;
    memcpy(into, s->text, length);
    loose(&s->lock);
    return (int64_t)length;
}

/* What is counted. Each worker writes only in the part of its seat, so nobody waits for anybody, and whoever has the seat next goes on with
 * the same numbers. Cell 0 takes what there is no room for, and cell 1 says how many are in use. */
#define CELLS 32768
#define NAMED 32
static uint64_t (*ledger)[CELLS];

int32_t bloodgate_ledger(void) {
    if (ledger)
        return 0;
    void *all = shared(SEATS * sizeof *ledger, &files[3]);
    if (!all)
        return -1;
    ledger = all;
    return 0;
}

/* The first of so many cells that belong to a key, in the part of this process. 0 if there is no room. Before them are the key and how many
 * they are. */
uint32_t bloodgate_cells(uint64_t key, uint32_t count) {
    if (!ledger)
        return 0;
    uint64_t *own = ledger[own_seat], used = own[1] < NAMED ? NAMED : own[1];
    for (uint64_t at = NAMED; at < used; at += 2 + own[at + 1])
        if (own[at] == key)
            return (uint32_t)at + 2;
    if (!count || count > CELLS || used + 2 + count > CELLS)
        return 0;
    own[used] = key;
    own[used + 1] = count;
    /* Whoever reads sees the key before it sees that there is one more. */
    __atomic_store_n(&own[1], used + 2 + count, __ATOMIC_RELEASE);
    return (uint32_t)used + 2;
}

int32_t bloodgate_add(uint32_t cell, int64_t more) {
    if (ledger && cell && cell < CELLS)
        __atomic_store_n(&ledger[own_seat][cell], ledger[own_seat][cell] + (uint64_t)more, __ATOMIC_RELAXED);
    return 0;
}

uint64_t bloodgate_cell(int32_t seat, uint32_t cell) {
    return ledger && seat >= 0 && seat < SEATS && cell < CELLS ? __atomic_load_n(&ledger[seat][cell], __ATOMIC_ACQUIRE) : 0;
}

/* Only for a part whose worker is gone, and for the own one. */
int32_t bloodgate_set_cell(int32_t seat, uint32_t cell, uint64_t to) {
    if (ledger && seat >= 0 && seat < SEATS && cell > 1 && cell < CELLS)
        __atomic_store_n(&ledger[seat][cell], to, __ATOMIC_RELAXED);
    return 0;
}

int32_t bloodgate_seat(void) { return own_seat; }

/* Billionths of a second since some time in the past. */
uint64_t bloodgate_clock(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000 + (uint64_t)now.tv_nsec;
}

/* The next program */

/* The file of a part of the shared memory, or -1 if nothing needed it yet. */
int32_t bloodgate_part(uint32_t which) { return which < PARTS ? files[which] : -1; }

/* The bell of the worker with this seat, or -1. */
int32_t bloodgate_bell_of(uint32_t seat) { return seat < bell_count ? bells[seat] : -1; }

/* Another program can go on with the shared memory only if this number is the same there. */
uint64_t bloodgate_layout(void) {
    const uint64_t sizes[] = {sizeof(struct row), sizeof(struct slot), SLOTS, FACTS, sizeof(struct lines), SEATS, CELLS, NAMED};
    uint64_t all = 14695981039346656037u;
    for (uint32_t n = 0; n < sizeof sizes / sizeof *sizes; n++)
        all = (all ^ sizes[n]) * 1099511628211u;
    return all;
}

/* Goes on with a part that the program before has left. */
int32_t bloodgate_adopt_part(uint32_t which, int32_t file) {
    struct stat found;
    if (which >= PARTS || files[which] >= 0 || fstat(file, &found) < 0 || !found.st_size) {
        errno = EINVAL;
        return -1;
    }
    void *all = mmap(0, (size_t)found.st_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_NORESERVE, file, 0);
    if (all == MAP_FAILED)
        return -1;
    files[which] = file;
    if (which == 0) {
        rows = all;
        row_count = (uint64_t)found.st_size / sizeof(struct row);
    } else if (which == 1) {
        slots = all;
    } else if (which == 2) {
        lines = all;
    } else {
        ledger = all;
    }
    return 0;
}

int32_t bloodgate_adopt_bell(int32_t bell) {
    if (bell_count == SEATS) {
        errno = EINVAL;
        return -1;
    }
    bells[bell_count++] = bell;
    return 0;
}

/* Whether the next program gets this descriptor. */
int32_t bloodgate_inherit(int32_t what, int32_t is_wanted) { return fcntl(what, F_SETFD, is_wanted ? 0 : FD_CLOEXEC); }

/* The words that this program was started with, one after the other. They are read before the process gets another name. */
static char first_words[65536];
static ssize_t first_length;

static ssize_t words_of_start(void) {
    if (!first_length) {
        int file = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
        if (file < 0)
            return -1;
        first_length = read(file, first_words, sizeof first_words - 1);
        close(file);
    }
    return first_length;
}

/* Lists of processes show this name from now on. The system reads it where the words of the start lie, and goes on into the environment behind
 * them if there is no zero at their end. So a name that is longer takes that place too, and the environment moves away first. */
void bloodgate_call_it(const uint8_t *name, uint64_t length) {
    static char *start, *end, *last;
    static int has_moved;
    if (words_of_start() <= 0)
        return;
    if (!start) {
        char text[2048];
        int file = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
        if (file < 0)
            return;
        ssize_t got = read(file, text, sizeof text - 1);
        close(file);
        text[got > 0 ? got : 0] = 0;
        /* The third field follows the name of the program, which may have anything in it. */
        char *at = strrchr(text, ')');
        for (int field = 2; at && field < 48; field++)
            at = strchr(at + 1, ' ');
        unsigned long long from, to, env_from, env_to;
        if (!at || sscanf(at, "%llu %llu %llu %llu", &from, &to, &env_from, &env_to) != 4 || !from || to <= from)
            return;
        start = (char *)from;
        end = last = (char *)to;
        if (env_from == to && env_to > to)
            last = (char *)env_to;
    }
    if (length >= (uint64_t)(end - start) && last > end && !has_moved) {
        for (char **one = environ; one && *one; one++) {
            if (*one < start || *one >= last)
                continue;
            char *copy = strdup(*one);
            if (!copy)
                return;
            *one = copy;
        }
        has_moved = 1;
    }
    uint64_t room = (has_moved ? last : end) - start;
    if (length >= room)
        length = room - 1;
    memset(start, 0, room);
    memcpy(start, name, length);
}

/* This process goes on with the program at a path, with the words that it was started with. `value` is what the program finds in its
 * environment under BLOODGATE_BEFORE. Comes back only if that is not possible. */
int32_t bloodgate_go_on_as(const uint8_t *path, uint64_t length, const uint8_t *value, uint64_t value_length) {
    static char program[4096], before[64];
    char *all[64];
    uint32_t count = 0;
    if (name_of(path, length, program) < 0)
        return -1;
    if (value_length >= sizeof before) {
        errno = EINVAL;
        return -1;
    }
    memcpy(before, value, value_length);
    before[value_length] = 0;
    ssize_t end = words_of_start();
    if (end < 0)
        return -1;
    for (char *at = first_words; at < first_words + end && count < 63; at += strlen(at) + 1)
        all[count++] = at;
    if (!count)
        all[count++] = program;
    all[count] = 0;
    if (setenv("BLOODGATE_BEFORE", before, 1) < 0)
        return -1;
    return execv(program, all);
}

/* Whether this child has ended. */
int32_t bloodgate_ended_one(int32_t process, int32_t *status) { return waitpid(process, status, WNOHANG); }
