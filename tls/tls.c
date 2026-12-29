/* Joins BoringSSL to sockets that never block. A "side" is what many connections have in common, and a "line" is one connection.
 * Both are numbers for the caller. One thread uses all of this. Whatever is made before a fork, both processes have. */
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/mem.h>
#include <openssl/pem.h>
#include <openssl/pool.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/* What a call gives if it is no number of bytes. */
enum { BLOCKED = -1, FAILED = -2 };
/* What a handshake waits for. */
enum { DONE = 0, WANTS_READ = 1, WANTS_WRITE = 2, BROKEN = -1 };
/* Why something failed. The upper half has the number that the library gives. */
enum { NOT_TLS = 1, EXPIRED, NOT_YET, OTHER_NAME, UNKNOWN_AUTHORITY, SELF_SIGNED, BAD_CERTIFICATE, ALERT, CLOSED, OTHER };
/* What is wrong with the files of a side. */
enum { NO_MEMORY = -1, NO_AUTHORITY = -2, BAD_AUTHORITY = -3, BAD_CHAIN = -4, BAD_KEY = -5, OTHER_KEY = -6 };

#define RECORD 16384
/* No record is longer, with all that the library may hold of it. */
#define LONGEST 17000

/* An authority. Only its name and its place in `all` are in memory of their own, and a certificate is read when somebody shows one from it.
 * So the hundreds of a system take little, and all workers share them. */
struct authority {
    uint32_t name;
    uint32_t at;
    uint32_t length;
};

struct side {
    SSL_CTX *ctx;
    int is_server;
    struct authority *authorities;
    uint32_t count;
    uint8_t *all;
    size_t length;
    /* Lines that still use it, and one for the caller. */
    uint32_t users;
    /* No other side has had it. */
    uint64_t serial;
};

struct line {
    SSL *ssl;
    int fd;
    int32_t side;
    int32_t why;
    /* 0: open, 1: closed as it should be, 2: broken. */
    int ending;
    /* Which application it is, for the session of the next connection. */
    uint64_t serial;
    uint32_t length;
    char key[];
};

/* Sessions to go on with. A new one takes the place of the oldest. */
#define SESSIONS 64
static struct { uint64_t serial; uint32_t length; char *key; SSL_SESSION *session; } sessions[SESSIONS];
static uint32_t next_session;

static struct side **sides;
static struct line **lines;
static int32_t side_room, line_room;
static uint64_t serial;
static BIO_METHOD *method;
static CRYPTO_BUFFER_POOL *pool;
static int line_index = -1;

/* What was read ahead of what the library has asked for. Each call that reads leaves nothing here. */
static uint8_t ahead[65536];
static size_t ahead_from, ahead_to;
/* So much may still be read ahead. The plain text of all of it has room where the caller wants it. */
static size_t budget;
/* During a handshake only what is asked for is read: what follows may already be an answer. */
static int is_exact;

/* A free place in a table of pointers, or -1. */
static int32_t place_in(void ***table, int32_t *room) {
    for (int32_t i = 0; i < *room; i++)
        if (!(*table)[i])
            return i;
    if (*room > INT32_MAX / 4)
        return -1;
    int32_t more = *room ? *room * 2 : 16;
    void **grown = realloc(*table, (size_t)more * sizeof *grown);
    if (!grown)
        return -1;
    memset(grown + *room, 0, (size_t)(more - *room) * sizeof *grown);
    int32_t first = *room;
    *table = grown;
    *room = more;
    return first;
}

static struct side *side_of(int32_t n) { return n >= 0 && n < side_room ? sides[n] : NULL; }
static struct line *line_of(int32_t n) { return n >= 0 && n < line_room ? lines[n] : NULL; }

/* The socket, as the library sees it. */

static int put(BIO *bio, const char *from, int length) {
    struct line *l = BIO_get_data(bio);
    BIO_clear_retry_flags(bio);
    ssize_t n = send(l->fd, from, (size_t)length, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        BIO_set_retry_write(bio);
    return (int)n;
}

static int take(BIO *bio, char *into, int length) {
    struct line *l = BIO_get_data(bio);
    BIO_clear_retry_flags(bio);
    if (length <= 0)
        return 0;
    if (is_exact) {
        ssize_t n = recv(l->fd, into, (size_t)length, MSG_DONTWAIT);
        if (n < 0 && (errno == EAGAIN || errno == EINTR))
            BIO_set_retry_read(bio);
        return (int)n;
    }
    if (ahead_from == ahead_to && budget > 0) {
        ssize_t n = recv(l->fd, ahead, budget < sizeof ahead ? budget : sizeof ahead, MSG_DONTWAIT);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EINTR))
                BIO_set_retry_read(bio);
            return (int)n;
        }
        ahead_from = 0;
        ahead_to = (size_t)n;
        budget -= (size_t)n;
    }
    if (ahead_from < ahead_to) {
        size_t n = ahead_to - ahead_from < (size_t)length ? ahead_to - ahead_from : (size_t)length;
        memcpy(into, ahead + ahead_from, n);
        ahead_from += n;
        return (int)n;
    }
    BIO_set_retry_read(bio);
    return -1;
}

static long control(BIO *bio, int command, long number, void *more) {
    (void)bio, (void)number, (void)more;
    return command == BIO_CTRL_FLUSH;
}

static int begin(void) {
    if (method)
        return 1;
    line_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    pool = CRYPTO_BUFFER_POOL_new();
    BIO_METHOD *made = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK, "line");
    if (line_index < 0 || !pool || !made)
        return 0;
    BIO_meth_set_write(made, put);
    BIO_meth_set_read(made, take);
    BIO_meth_set_ctrl(made, control);
    method = made;
    return 1;
}

/* Sessions */

static int is_key(uint32_t n, const struct line *l) {
    return sessions[n].session && sessions[n].serial == l->serial && sessions[n].length == l->length &&
           !memcmp(sessions[n].key, l->key, l->length);
}

static int remember(SSL *ssl, SSL_SESSION *session) {
    struct line *l = SSL_get_ex_data(ssl, line_index);
    if (!l)
        return 0;
    uint32_t n = 0;
    while (n < SESSIONS && !is_key(n, l))
        n++;
    if (n == SESSIONS) {
        char *key = malloc(l->length + 1u);
        if (!key)
            return 0;
        memcpy(key, l->key, l->length);
        n = next_session;
        next_session = (next_session + 1) % SESSIONS;
        free(sessions[n].key);
        sessions[n].key = key;
        sessions[n].serial = l->serial;
        sessions[n].length = l->length;
    }
    SSL_SESSION_free(sessions[n].session);
    sessions[n].session = session;
    return 1;
}

/* Certificates */

/* Checks what the other side shows. Only the authorities that could have signed it are read. */
static int check(X509_STORE_CTX *store, void *data) {
    const struct side *s = data;
    STACK_OF(X509) *shown = X509_STORE_CTX_get0_untrusted(store), *known = sk_X509_new_null();
    if (!known)
        return 0;
    for (size_t i = 0; i < sk_X509_num(shown); i++) {
        uint32_t name = X509_NAME_hash(X509_get_issuer_name(sk_X509_value(shown, i)));
        for (uint32_t k = 0; k < s->count; k++) {
            if (s->authorities[k].name != name)
                continue;
            const uint8_t *at = s->all + s->authorities[k].at;
            X509 *one = d2i_X509(NULL, &at, (long)s->authorities[k].length);
            if (one && !sk_X509_push(known, one))
                X509_free(one);
        }
    }
    X509_STORE_CTX_set0_trusted_stack(store, known);
    int is_right = X509_verify_cert(store) == 1;
    X509_STORE_CTX_set0_trusted_stack(store, NULL);
    sk_X509_pop_free(known, X509_free);
    return is_right;
}

static int accept_any(X509_STORE_CTX *store, void *data) {
    (void)data;
    X509_STORE_CTX_set_error(store, X509_V_OK);
    return 1;
}

/* Reads the authorities in a text. If one is broken, that matters only if `is_own`. */
static int32_t trust(struct side *s, const uint8_t *text, uint64_t length, int is_own) {
    BIO *bio = BIO_new_mem_buf(text, length > INT_MAX ? INT_MAX : (int)length);
    char *kind, *header;
    uint8_t *data;
    long size;
    int32_t result = bio ? 0 : NO_MEMORY;
    uint32_t room = 0;
    while (!result && PEM_read_bio(bio, &kind, &header, &data, &size)) {
        const uint8_t *at = data;
        int is_one = !strcmp(kind, PEM_STRING_X509) || !strcmp(kind, PEM_STRING_X509_OLD);
        X509 *one = is_one ? d2i_X509(NULL, &at, size) : NULL;
        if (one && s->length + (size_t)size <= UINT32_MAX) {
            if (s->count == room) {
                room = room ? room * 2 : 8;
                struct authority *grown = realloc(s->authorities, room * sizeof *grown);
                if (grown)
                    s->authorities = grown;
                else
                    result = NO_MEMORY;
            }
            uint8_t *all = result ? NULL : realloc(s->all, s->length + (size_t)size);
            if (all) {
                memcpy(all + s->length, data, (size_t)size);
                s->all = all;
                s->authorities[s->count++] = (struct authority){X509_NAME_hash(X509_get_subject_name(one)), (uint32_t)s->length, (uint32_t)size};
                s->length += (size_t)size;
            } else {
                result = NO_MEMORY;
            }
        } else if (is_one && is_own) {
            result = BAD_AUTHORITY;
        }
        X509_free(one);
        OPENSSL_free(kind);
        OPENSSL_free(header);
        OPENSSL_free(data);
    }
    BIO_free(bio);
    ERR_clear_error();
    return result ? result : s->count ? 0 : NO_AUTHORITY;
}

/* Shows a certificate, with those that have signed it behind it. */
static int32_t show(SSL_CTX *ctx, const uint8_t *chain, uint64_t chain_length, const uint8_t *key, uint64_t key_length) {
    if (chain_length > INT_MAX || key_length > INT_MAX)
        return BAD_CHAIN;
    BIO *bio = BIO_new_mem_buf(chain, (int)chain_length);
    X509 *one = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
    int32_t result = one && SSL_CTX_use_certificate(ctx, one) == 1 ? 0 : BAD_CHAIN;
    X509_free(one);
    while (!result && (one = PEM_read_bio_X509(bio, NULL, NULL, NULL)))
        if (SSL_CTX_add0_chain_cert(ctx, one) != 1) {
            X509_free(one);
            result = BAD_CHAIN;
        }
    BIO_free(bio);
    if (!result) {
        bio = BIO_new_mem_buf(key, (int)key_length);
        /* An empty password, so that nobody is asked for one at the terminal. */
        EVP_PKEY *own = bio ? PEM_read_bio_PrivateKey(bio, NULL, NULL, (void *)"") : NULL;
        if (!own)
            result = BAD_KEY;
        else if (SSL_CTX_use_PrivateKey(ctx, own) != 1 || SSL_CTX_check_private_key(ctx) != 1)
            result = OTHER_KEY;
        EVP_PKEY_free(own);
        BIO_free(bio);
    }
    ERR_clear_error();
    return result;
}

static void let_go(int32_t n) {
    struct side *s = sides[n];
    if (--s->users)
        return;
    for (uint32_t i = 0; i < SESSIONS; i++)
        if (sessions[i].session && sessions[i].serial == s->serial) {
            SSL_SESSION_free(sessions[i].session);
            sessions[i].session = NULL;
        }
    SSL_CTX_free(s->ctx);
    free(s->authorities);
    free(s->all);
    free(s);
    sides[n] = NULL;
}

/* What connections to applications have in common, or to visitors. `checks`: 0 takes every certificate, 1 those of the authorities,
 * and 2 also says so if one of these is broken. Without a chain it shows none. */
int32_t bloodgate_tls_side(int32_t is_server, int32_t checks, const uint8_t *authorities, uint64_t authorities_length, const uint8_t *chain,
                           uint64_t chain_length, const uint8_t *key, uint64_t key_length) {
    struct side *s = begin() ? calloc(1, sizeof *s) : NULL;
    int32_t n = s ? place_in((void ***)&sides, &side_room) : -1;
    if (n < 0) {
        free(s);
        return NO_MEMORY;
    }
    sides[n] = s;
    s->users = 1;
    s->serial = ++serial;
    s->is_server = is_server;
    s->ctx = SSL_CTX_new(is_server ? TLS_server_method() : TLS_client_method());
    int32_t result = s->ctx ? 0 : NO_MEMORY;
    if (!result) {
        SSL_CTX_set_min_proto_version(s->ctx, TLS1_2_VERSION);
        SSL_CTX_set_mode(s->ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        SSL_CTX_set0_buffer_pool(s->ctx, pool);
        SSL_CTX_set_cert_verify_callback(s->ctx, checks ? check : accept_any, s);
        SSL_CTX_set_verify(s->ctx, checks ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, NULL);
        if (!is_server) {
            static const uint8_t protocols[] = "\x08http/1.1";
            SSL_CTX_set_alpn_protos(s->ctx, protocols, sizeof protocols - 1);
            SSL_CTX_set_session_cache_mode(s->ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
            SSL_CTX_sess_set_new_cb(s->ctx, remember);
        }
        /* The library would make the keys for sessions with the first one, and so others in each process after a fork. */
        uint8_t keys[48];
        if (is_server && (RAND_bytes(keys, sizeof keys) != 1 || SSL_CTX_set_tlsext_ticket_keys(s->ctx, keys, sizeof keys) != 1))
            result = NO_MEMORY;
        if (checks && !result)
            result = trust(s, authorities, authorities_length, checks == 2);
    }
    if (!result && chain_length)
        result = show(s->ctx, chain, chain_length, key, key_length);
    if (!result)
        return n;
    let_go(n);
    return result;
}

/* The caller needs a side no more. Its lines go on. */
int32_t bloodgate_tls_forget(int32_t side) {
    if (!side_of(side))
        return -1;
    let_go(side);
    return 0;
}

/* Connections */

static int32_t why_of(const struct line *l, int error) {
    long shown = SSL_get_verify_result(l->ssl);
    if (error == SSL_ERROR_SYSCALL)
        return CLOSED;
    uint32_t code = ERR_peek_error();
    int reason = ERR_GET_REASON(code);
    if (ERR_GET_LIB(code) != ERR_LIB_SSL)
        return OTHER | reason << 8;
    if (reason == SSL_R_CERTIFICATE_VERIFY_FAILED) {
        switch (shown) {
        case X509_V_ERR_CERT_HAS_EXPIRED:
            return EXPIRED;
        case X509_V_ERR_CERT_NOT_YET_VALID:
            return NOT_YET;
        case X509_V_ERR_HOSTNAME_MISMATCH:
        case X509_V_ERR_IP_ADDRESS_MISMATCH:
            return OTHER_NAME;
        case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
        case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
        case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
        case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
            return UNKNOWN_AUTHORITY;
        case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
            return SELF_SIGNED;
        }
        return BAD_CERTIFICATE | (int32_t)(shown << 8);
    }
    if (reason >= SSL_AD_REASON_OFFSET)
        return ALERT | (reason - SSL_AD_REASON_OFFSET) << 8;
    if (reason == SSL_R_WRONG_VERSION_NUMBER || reason == SSL_R_HTTP_REQUEST || reason == SSL_R_UNEXPECTED_RECORD)
        return NOT_TLS;
    return OTHER | reason << 8;
}

/* A connection on an open socket, which stays with the caller. It asks for `name` and checks it, which may be an address. `key` says which
 * application it is: the session of the last connection with the same name and key goes on. */
int32_t bloodgate_tls_open(int32_t side, int32_t fd, const uint8_t *name, uint64_t name_length, const uint8_t *key, uint64_t key_length) {
    struct side *s = side_of(side);
    char text[256];
    if (!s || name_length >= sizeof text || memchr(name, 0, name_length) || key_length > 4096)
        return -1;
    memcpy(text, name, name_length);
    text[name_length] = 0;
    uint32_t length = (uint32_t)(name_length + 1 + key_length);
    struct line *l = calloc(1, sizeof *l + length);
    int32_t n = l ? place_in((void ***)&lines, &line_room) : -1;
    SSL *ssl = n >= 0 ? SSL_new(s->ctx) : NULL;
    BIO *bio = ssl ? BIO_new(method) : NULL;
    if (!bio)
        goto wrong;
    l->ssl = ssl;
    l->fd = fd;
    l->side = side;
    l->serial = s->serial;
    l->length = length;
    memcpy(l->key, text, name_length + 1);
    memcpy(l->key + name_length + 1, key, key_length);
    BIO_set_data(bio, l);
    BIO_set_init(bio, 1);
    SSL_set_bio(ssl, bio, bio);
    SSL_set_shed_handshake_config(ssl, 1);
    if (s->is_server) {
        SSL_set_accept_state(ssl);
    } else {
        SSL_set_connect_state(ssl);
        SSL_set_ex_data(ssl, line_index, l);
        uint8_t address[16];
        size_t bytes = inet_pton(AF_INET, text, address) == 1 ? 4 : inet_pton(AF_INET6, text, address) == 1 ? 16 : 0;
        SSL_set_hostflags(ssl, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
        if (bytes ? X509_VERIFY_PARAM_set1_ip(SSL_get0_param(ssl), address, bytes) != 1
                  : SSL_set_tlsext_host_name(ssl, text) != 1 || SSL_set1_host(ssl, text) != 1)
            goto wrong;
        for (uint32_t i = 0; i < SESSIONS; i++)
            if (is_key(i, l))
                SSL_set_session(ssl, sessions[i].session);
    }
    lines[n] = l;
    s->users++;
    return n;
wrong:
    ERR_clear_error();
    SSL_free(ssl);
    free(l);
    return -1;
}

/* Goes on with the handshake. */
int32_t bloodgate_tls_shake(int32_t line) {
    struct line *l = line_of(line);
    if (!l)
        return BROKEN;
    is_exact = 1;
    int done = SSL_do_handshake(l->ssl);
    is_exact = 0;
    if (done == 1)
        return DONE;
    int error = SSL_get_error(l->ssl, done);
    if (error == SSL_ERROR_WANT_READ)
        return WANTS_READ;
    if (error == SSL_ERROR_WANT_WRITE)
        return WANTS_WRITE;
    l->why = why_of(l, error);
    l->ending = 2;
    ERR_clear_error();
    return BROKEN;
}

/* Reads all that is there and fits. There has to be room for more than a record. */
int64_t bloodgate_tls_read(int32_t line, uint8_t *into, uint64_t room) {
    struct line *l = line_of(line);
    if (!l || room <= LONGEST || room > INT_MAX)
        return FAILED;
    /* The library may hold most of a record from before, so the text of that has room as well. */
    budget = room - LONGEST;
    size_t got = 0;
    while (got < room && !l->ending) {
        int n = SSL_read(l->ssl, into + got, (int)(room - got));
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        int error = SSL_get_error(l->ssl, n);
        if (error == SSL_ERROR_WANT_READ)
            break;
        l->ending = error == SSL_ERROR_ZERO_RETURN ? 1 : 2;
        if (l->ending == 2)
            l->why = why_of(l, error);
        ERR_clear_error();
    }
    /* This cannot happen. If it did, bytes of one connection would be read as those of another. */
    if (ahead_from < ahead_to && !l->ending)
        l->ending = 2;
    ahead_from = ahead_to = budget = 0;
    if (got)
        return (int64_t)got;
    return l->ending == 0 ? BLOCKED : l->ending == 1 ? 0 : FAILED;
}

/* Sends two parts, one behind the other. What it did not take has to come again, with the same bytes in front. */
int64_t bloodgate_tls_write(int32_t line, const uint8_t *a, uint64_t a_length, const uint8_t *b, uint64_t b_length) {
    static uint8_t joined[RECORD];
    struct line *l = line_of(line);
    if (!l)
        return FAILED;
    uint64_t sent = 0, all = a_length + b_length;
    while (sent < all) {
        size_t size = all - sent < RECORD ? (size_t)(all - sent) : RECORD;
        const uint8_t *from;
        if (sent >= a_length) {
            from = b + (sent - a_length);
        } else if (a_length - sent >= size) {
            from = a + sent;
        } else {
            size_t first = (size_t)(a_length - sent);
            memcpy(joined, a + sent, first);
            memcpy(joined + first, b, size - first);
            from = joined;
        }
        int n = SSL_write(l->ssl, from, (int)size);
        if (n > 0) {
            sent += (uint64_t)n;
            continue;
        }
        int error = SSL_get_error(l->ssl, n);
        ERR_clear_error();
        if (error == SSL_ERROR_WANT_WRITE)
            return sent ? (int64_t)sent : BLOCKED;
        return FAILED;
    }
    return (int64_t)sent;
}

/* Whether nothing more comes, also if the last read gave something. */
int32_t bloodgate_tls_is_over(int32_t line) {
    struct line *l = line_of(line);
    return !l || l->ending != 0;
}

/* Why a line is broken, or 0. */
int32_t bloodgate_tls_why(int32_t line) {
    struct line *l = line_of(line);
    return l ? l->why : 0;
}

/* Whether it goes on with the session of an older one. */
int32_t bloodgate_tls_is_resumed(int32_t line) {
    struct line *l = line_of(line);
    return l && SSL_session_reused(l->ssl);
}

/* Says that nothing more goes out. */
int32_t bloodgate_tls_end(int32_t line) {
    struct line *l = line_of(line);
    if (!l)
        return -1;
    if (l->ending != 2 && !SSL_in_init(l->ssl))
        SSL_shutdown(l->ssl);
    ERR_clear_error();
    return 0;
}

/* Gives a line back. The socket stays open. */
int32_t bloodgate_tls_close(int32_t line) {
    struct line *l = line_of(line);
    if (!l)
        return -1;
    bloodgate_tls_end(line);
    SSL_free(l->ssl);
    let_go(l->side);
    free(l);
    lines[line] = NULL;
    return 0;
}

/* The number of lines, for tests. */
int32_t bloodgate_tls_count(void) {
    int32_t count = 0;
    for (int32_t i = 0; i < line_room; i++)
        count += lines[i] != NULL;
    return count;
}
