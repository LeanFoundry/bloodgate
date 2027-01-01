/* Joins BoringSSL to sockets that never block. A "side" is what many connections have in common, and a "line" is one connection.
 * Both are numbers for the caller. One thread uses all of this. Whatever is made before a fork, both processes have. */
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ec_key.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/mem.h>
#include <openssl/pem.h>
#include <openssl/pool.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

/* What a call gives if it is no number of bytes. */
enum { BLOCKED = -1, FAILED = -2 };
/* What a handshake waits for. */
enum { DONE = 0, WANTS_READ = 1, WANTS_WRITE = 2, WANTS_SITE = 3, BROKEN = -1 };
/* Why something failed. The upper half has the number that the library gives. */
enum { NOT_TLS = 1, EXPIRED, NOT_YET, OTHER_NAME, UNKNOWN_AUTHORITY, SELF_SIGNED, BAD_CERTIFICATE, ALERT, CLOSED, OTHER };
/* What is wrong with the files of a side. */
enum { NO_MEMORY = -1, NO_AUTHORITY = -2, BAD_AUTHORITY = -3, BAD_CHAIN = -4, BAD_KEY = -5, OTHER_KEY = -6, BAD_CIPHER = -7 };
/* What a line tells about itself. */
enum { NAME = 0, VERSION, CIPHER, GROUP, PROTOCOL, SUBJECT, ISSUER, SERIAL, PRINT };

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

/* The ciphers that visitors may have, the fastest one first. */
static const struct cipher { uint16_t id; const char *name, *standard; } ciphers[] = {
    {0x1301, "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"},
    {0x1302, "TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384"},
    {0x1303, "TLS_CHACHA20_POLY1305_SHA256", "TLS_CHACHA20_POLY1305_SHA256"},
    {0xc02b, "ECDHE-ECDSA-AES128-GCM-SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
    {0xc02f, "ECDHE-RSA-AES128-GCM-SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
    {0xc02c, "ECDHE-ECDSA-AES256-GCM-SHA384", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
    {0xc030, "ECDHE-RSA-AES256-GCM-SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
    {0xcca9, "ECDHE-ECDSA-CHACHA20-POLY1305", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"},
    {0xcca8, "ECDHE-RSA-CHACHA20-POLY1305", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"},
};
#define CIPHERS (sizeof ciphers / sizeof *ciphers)
/* One bit for each of them. */
#define OF_13 0x007u
#define OF_12 0x1f8u
#define CHACHA 0x184u

/* What visitors have to agree with. */
struct rules {
    int32_t oldest, newest, is_safe, needs_client;
    uint32_t ciphers;
};

struct side {
    SSL_CTX *ctx;
    int is_server;
    /* Without one, a line asks which side has it. */
    int has_certificate;
    struct rules rules;
    int has_http2;
    /* Sessions go on only where the same rules hold. */
    uint8_t context[SHA256_DIGEST_LENGTH];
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
    /* The side with the certificate and the rules for a visitor, or -1. */
    int32_t chosen;
    int32_t why;
    /* The library still has a message of its own to send. */
    int is_behind;
    /* The length of a part that the library has taken without saying so, and how much of what comes next it had already. */
    size_t held, known;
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
/* The key for sessions, and the one before it. All processes make the next one from it at the same time, so they agree. */
#define TURN 43200
static struct { uint8_t now[SHA256_DIGEST_LENGTH], before[SHA256_DIGEST_LENGTH]; int64_t turn; int is_there; } secret;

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

static void derive(uint8_t into[SHA256_DIGEST_LENGTH], const uint8_t from[SHA256_DIGEST_LENGTH], uint8_t use) {
    uint8_t text[SHA256_DIGEST_LENGTH + 1];
    memcpy(text, from, SHA256_DIGEST_LENGTH);
    text[SHA256_DIGEST_LENGTH] = use;
    SHA256(text, sizeof text, into);
    OPENSSL_cleanse(text, sizeof text);
}

/* Changes the key for sessions if it is time. A key does not tell the ones before it, and is gone after two turns. */
int32_t bloodgate_tls_renew(int64_t time) {
    int64_t turn = time / TURN;
    if (!secret.is_there) {
        if (RAND_bytes(secret.now, sizeof secret.now) != 1 || RAND_bytes(secret.before, sizeof secret.before) != 1)
            return NO_MEMORY;
        secret.turn = turn;
        secret.is_there = 1;
    }
    for (; secret.turn < turn; secret.turn++) {
        memcpy(secret.before, secret.now, sizeof secret.now);
        derive(secret.now, secret.before, 'n');
    }
    return 0;
}

/* Writes down the keys for sessions, so that the next program can go on with them. Returns the length, or 0 if there are none. */
int32_t bloodgate_tls_keys(uint8_t *into, uint64_t room) {
    if (!secret.is_there || room < sizeof secret)
        return 0;
    memcpy(into, &secret, sizeof secret);
    return sizeof secret;
}

/* Goes on with the keys of the program before. */
int32_t bloodgate_tls_use_keys(const uint8_t *from, uint64_t length) {
    if (length != sizeof secret)
        return -1;
    memcpy(&secret, from, sizeof secret);
    return 0;
}

/* Gives the library the key for a ticket. */
static int unlock(SSL *ssl, uint8_t *name, uint8_t *iv, EVP_CIPHER_CTX *cipher, HMAC_CTX *mac, int is_new) {
    (void)ssl;
    if (bloodgate_tls_renew(time(NULL)))
        return -1;
    for (int is_old = 0; is_old < 2; is_old++) {
        const uint8_t *from = is_old ? secret.before : secret.now;
        uint8_t own[SHA256_DIGEST_LENGTH], key[SHA256_DIGEST_LENGTH], seal[SHA256_DIGEST_LENGTH];
        derive(own, from, 'i');
        if (is_new) {
            memcpy(name, own, SSL_TICKET_KEY_NAME_LEN);
            if (RAND_bytes(iv, 16) != 1)
                return -1;
        } else if (CRYPTO_memcmp(name, own, SSL_TICKET_KEY_NAME_LEN)) {
            continue;
        }
        derive(key, from, 'k');
        derive(seal, from, 's');
        int is_fine = EVP_CipherInit_ex(cipher, EVP_aes_256_cbc(), NULL, key, iv, is_new) == 1 &&
                      HMAC_Init_ex(mac, seal, sizeof seal, EVP_sha256(), NULL) == 1;
        OPENSSL_cleanse(key, sizeof key);
        OPENSSL_cleanse(seal, sizeof seal);
        return !is_fine ? -1 : is_old ? 2 : 1;
    }
    return 0;
}

/* Visitors */

/* Computes what a session depends on. */
static void mark(struct side *s) {
    SHA256_CTX hash;
    SHA256_Init(&hash);
    SHA256_Update(&hash, &s->rules, sizeof s->rules);
    if (s->length)
        SHA256_Update(&hash, s->all, s->length);
    SHA256_Final(s->context, &hash);
}

static int set_ciphers(SSL *ssl, const struct side *s, const SSL_CLIENT_HELLO *hello) {
    /* Small devices without hardware for AES put ChaCha20 first. For all others AES with the shorter key is the fastest. */
    int is_small = 0;
    for (size_t i = 0; i + 1 < hello->cipher_suites_len; i += 2) {
        uint16_t id = (uint16_t)(hello->cipher_suites[i] << 8 | hello->cipher_suites[i + 1]);
        /* Browsers begin with a number that nobody knows, so that servers get used to such numbers. */
        if ((id & 0x0f0f) == 0x0a0a)
            continue;
        is_small = id == 0x1303 || id == 0xcca8 || id == 0xcca9;
        break;
    }
    uint16_t new[CIPHERS];
    size_t count = 0;
    char old[CIPHERS * 32] = "";
    for (int part = 0; part < 2; part++)
        for (size_t i = 0; i < CIPHERS; i++) {
            uint32_t bit = 1u << i;
            if (!(s->rules.ciphers & bit) || (is_small && !(CHACHA & bit)) != part)
                continue;
            if (bit & OF_13) {
                new[count++] = ciphers[i].id;
            } else {
                strcat(old, *old ? ":" : "");
                strcat(old, ciphers[i].name);
            }
        }
    SSL_set_options(ssl, SSL_OP_CIPHER_SERVER_PREFERENCE);
    return SSL_set1_tls13_ciphers(ssl, new, NULL, count) == 1 && SSL_set_strict_cipher_list(ssl, old) == 1;
}

/* The library has read what a visitor wants, and nothing is decided yet. */
static enum ssl_select_cert_result_t select_side(const SSL_CLIENT_HELLO *hello) {
    static const uint16_t all[] = {SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519, SSL_GROUP_SECP256R1, SSL_GROUP_SECP384R1};
    SSL *ssl = hello->ssl;
    struct line *l = SSL_get_ex_data(ssl, line_index);
    struct side *s = side_of(l->chosen);
    if (!s) {
        s = side_of(l->side);
        if (!s->has_certificate)
            return ssl_select_cert_retry;
    }
    const struct rules *r = &s->rules;
    int checks = SSL_CTX_get_verify_mode(s->ctx);
    if (checks != SSL_VERIFY_NONE && r->needs_client)
        checks |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    if (!SSL_set_SSL_CTX(ssl, s->ctx) || SSL_set_min_proto_version(ssl, r->oldest == 13 ? TLS1_3_VERSION : TLS1_2_VERSION) != 1 ||
        SSL_set_max_proto_version(ssl, r->newest == 12 ? TLS1_2_VERSION : TLS1_3_VERSION) != 1 ||
        SSL_set1_group_ids(ssl, all, r->is_safe ? 1 : sizeof all / sizeof *all) != 1 || !set_ciphers(ssl, s, hello) ||
        SSL_set_session_id_context(ssl, s->context, sizeof s->context) != 1)
        return ssl_select_cert_error;
    SSL_set_verify(ssl, checks, NULL);
    return ssl_select_cert_success;
}

/* Chooses between HTTP/2 and HTTP/1.1. */
static int select_protocol(SSL *ssl, const uint8_t **out, uint8_t *length, const uint8_t *offered, unsigned size, void *data) {
    static const uint8_t known[] = "\x02h2\x08http/1.1";
    const struct side *s = data;
    (void)ssl;
    size_t from = s->has_http2 ? 0 : 3;
    uint8_t *found;
    if (SSL_select_next_proto(&found, length, known + from, (unsigned)(sizeof known - 1 - from), offered, size) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = found;
    return SSL_TLSEXT_ERR_OK;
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

/* Until when a certificate is valid, in seconds since 1970, or -1. */
int64_t bloodgate_tls_expires(const uint8_t *chain, uint64_t length) {
    BIO *bio = length > INT_MAX ? NULL : BIO_new_mem_buf(chain, (int)length);
    X509 *one = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
    int64_t until = -1;
    if (one && !ASN1_TIME_to_posix(X509_get0_notAfter(one), &until))
        until = -1;
    X509_free(one);
    BIO_free(bio);
    ERR_clear_error();
    return until;
}

/* Shows a certificate, with those that have signed it behind it. The other side gets the first one that it can use. */
static int32_t show(struct side *s, const uint8_t *chain, uint64_t chain_length, const uint8_t *key, uint64_t key_length) {
    if (chain_length > INT_MAX || key_length > INT_MAX)
        return BAD_CHAIN;
    CRYPTO_BUFFER *all[16];
    size_t count = 0;
    int32_t result = 0;
    BIO *bio = BIO_new_mem_buf(chain, (int)chain_length);
    X509 *one;
    while (bio && !result && (one = PEM_read_bio_X509(bio, NULL, NULL, NULL))) {
        uint8_t *bytes = NULL;
        int size = i2d_X509(one, &bytes);
        X509_free(one);
        if (count == sizeof all / sizeof *all || size <= 0 || !(all[count] = CRYPTO_BUFFER_new(bytes, (size_t)size, pool)))
            result = BAD_CHAIN;
        else
            count++;
        OPENSSL_free(bytes);
    }
    BIO_free(bio);
    SSL_CREDENTIAL *own = SSL_CREDENTIAL_new_x509();
    if (!result && (!own || !count || SSL_CREDENTIAL_set1_cert_chain(own, all, count) != 1))
        result = BAD_CHAIN;
    if (!result) {
        bio = BIO_new_mem_buf(key, (int)key_length);
        /* An empty password, so that nobody is asked for one at the terminal. */
        EVP_PKEY *read = bio ? PEM_read_bio_PrivateKey(bio, NULL, NULL, (void *)"") : NULL;
        if (!read)
            result = BAD_KEY;
        else if (SSL_CREDENTIAL_set1_private_key(own, read) != 1 || SSL_CTX_add1_credential(s->ctx, own) != 1)
            result = OTHER_KEY;
        EVP_PKEY_free(read);
        BIO_free(bio);
    }
    while (count)
        CRYPTO_BUFFER_free(all[--count]);
    SSL_CREDENTIAL_free(own);
    ERR_clear_error();
    s->has_certificate |= !result;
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
        if (is_server) {
            s->rules = (struct rules){12, 13, 0, 0, OF_12 | OF_13};
            SSL_CTX_set_select_certificate_cb(s->ctx, select_side);
            SSL_CTX_set_alpn_select_cb(s->ctx, select_protocol, s);
            SSL_CTX_set_num_tickets(s->ctx, 1);
            SSL_CTX_set_session_psk_dhe_timeout(s->ctx, 2 * TURN);
            SSL_CTX_set_session_cache_mode(s->ctx, SSL_SESS_CACHE_OFF);
            if (bloodgate_tls_renew(time(NULL)) || SSL_CTX_set_tlsext_ticket_key_cb(s->ctx, unlock) != 1)
                result = NO_MEMORY;
        }
        if (checks && !result)
            result = trust(s, authorities, authorities_length, checks == 2);
    }
    if (!result && chain_length)
        result = show(s, chain, chain_length, key, key_length);
    if (!result) {
        mark(s);
        return n;
    }
    let_go(n);
    return result;
}

/* Another certificate for visitors who cannot use those before it. */
int32_t bloodgate_tls_add(int32_t side, const uint8_t *chain, uint64_t chain_length, const uint8_t *key, uint64_t key_length) {
    struct side *s = side_of(side);
    return s ? show(s, chain, chain_length, key, key_length) : NO_MEMORY;
}

/* What a side asks of visitors: versions are 12 or 13, and names of ciphers have a colon between them. A version without a cipher in
 * the list keeps all of its own. */
int32_t bloodgate_tls_rules(int32_t side, int32_t oldest, int32_t newest, int32_t is_safe, int32_t needs_client, int32_t has_http2,
                            const uint8_t *names, uint64_t length) {
    struct side *s = side_of(side);
    if (!s)
        return NO_MEMORY;
    uint32_t wanted = 0;
    for (uint64_t from = 0; from < length;) {
        const uint8_t *end = memchr(names + from, ':', length - from);
        size_t size = end ? (size_t)(end - names - from) : length - from, i = 0;
        while (i < CIPHERS && !(strlen(ciphers[i].name) == size && !memcmp(ciphers[i].name, names + from, size)) &&
               !(strlen(ciphers[i].standard) == size && !memcmp(ciphers[i].standard, names + from, size)))
            i++;
        if (i == CIPHERS)
            return BAD_CIPHER;
        wanted |= 1u << i;
        from += size + 1;
    }
    wanted |= (wanted & OF_13 ? 0 : OF_13) | (wanted & OF_12 ? 0 : OF_12);
    s->rules = (struct rules){oldest, newest, is_safe, needs_client, wanted};
    s->has_http2 = has_http2;
    if (!s->is_server && has_http2) {
        static const uint8_t both[] = "\x02h2\x08http/1.1";
        SSL_CTX_set_alpn_protos(s->ctx, both, sizeof both - 1);
    }
    if (SSL_CTX_get_verify_mode(s->ctx) != SSL_VERIFY_NONE) {
        /* So a browser offers only certificates that will do. */
        STACK_OF(X509_NAME) *known = sk_X509_NAME_new_null();
        for (uint32_t i = 0; known && i < s->count; i++) {
            const uint8_t *at = s->all + s->authorities[i].at;
            X509 *one = d2i_X509(NULL, &at, (long)s->authorities[i].length);
            X509_NAME *name = one ? X509_NAME_dup(X509_get_subject_name(one)) : NULL;
            if (name && !sk_X509_NAME_push(known, name))
                X509_NAME_free(name);
            X509_free(one);
        }
        SSL_CTX_set_client_CA_list(s->ctx, known);
        ERR_clear_error();
    }
    mark(s);
    return 0;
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
    l->chosen = -1;
    l->serial = s->serial;
    l->length = length;
    memcpy(l->key, text, name_length + 1);
    memcpy(l->key + name_length + 1, key, key_length);
    BIO_set_data(bio, l);
    BIO_set_init(bio, 1);
    SSL_set_bio(ssl, bio, bio);
    SSL_set_shed_handshake_config(ssl, 1);
    SSL_set_ex_data(ssl, line_index, l);
    if (s->is_server) {
        SSL_set_accept_state(ssl);
    } else {
        SSL_set_connect_state(ssl);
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

/* Says whose certificate and rules a visitor gets, after a handshake that wants to know. */
int32_t bloodgate_tls_choose(int32_t line, int32_t side) {
    struct line *l = line_of(line);
    struct side *s = side_of(side);
    if (!l || !s || !s->is_server || !s->has_certificate || l->chosen >= 0)
        return -1;
    l->chosen = side;
    s->users++;
    return 0;
}

/* Sends what the library has kept back. It has no text of the caller. */
static int catch_up(struct line *l) {
    int n = SSL_write(l->ssl, "", 0);
    l->is_behind = n < 0 && SSL_get_error(l->ssl, n) == SSL_ERROR_WANT_WRITE;
    ERR_clear_error();
    return !l->is_behind;
}

/* Goes on with the handshake. */
int32_t bloodgate_tls_shake(int32_t line) {
    struct line *l = line_of(line);
    if (!l)
        return BROKEN;
    is_exact = 1;
    int done = SSL_do_handshake(l->ssl);
    is_exact = 0;
    if (done == 1) {
        /* A visitor gets the ticket at once. Many systems keep back its next small packet until something has come. */
        if (side_of(l->side)->is_server)
            catch_up(l);
        return DONE;
    }
    int error = SSL_get_error(l->ssl, done);
    if (error == SSL_ERROR_WANT_READ)
        return WANTS_READ;
    if (error == SSL_ERROR_WANT_WRITE)
        return WANTS_WRITE;
    if (error == SSL_ERROR_PENDING_CERTIFICATE)
        return WANTS_SITE;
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

/* Sends two parts, one behind the other. What it did not take has to come again, with the same bytes in front, but maybe fewer. */
int64_t bloodgate_tls_write(int32_t line, const uint8_t *a, uint64_t a_length, const uint8_t *b, uint64_t b_length) {
    static uint8_t joined[RECORD];
    struct line *l = line_of(line);
    if (!l)
        return FAILED;
    if (l->is_behind && !catch_up(l))
        return BLOCKED;
    uint64_t sent = 0, all = a_length + b_length;
    while (sent < all) {
        if (l->known) {
            size_t again = all - sent < l->known ? (size_t)(all - sent) : l->known;
            sent += again;
            l->known -= again;
            continue;
        }
        size_t left = all - sent < RECORD ? (size_t)(all - sent) : RECORD;
        size_t size = l->held ? l->held : left;
        const uint8_t *from;
        if (size > left) {
            /* The library has made a record of it already, and looks at nothing but the length. */
            from = joined;
        } else if (sent >= a_length) {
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
            l->held = 0;
            if ((size_t)n > left) {
                l->known = (size_t)n - left;
                n = (int)left;
            }
            sent += (uint64_t)n;
            continue;
        }
        int error = SSL_get_error(l->ssl, n);
        ERR_clear_error();
        if (error == SSL_ERROR_WANT_WRITE) {
            l->held = size;
            return sent ? (int64_t)sent : BLOCKED;
        }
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

static int32_t copy(const char *text, uint8_t *into, uint64_t room) {
    size_t length = text ? strlen(text) : 0;
    if (length > room)
        length = room;
    if (length)
        memcpy(into, text, length);
    return (int32_t)length;
}

static int32_t hex(const uint8_t *from, size_t length, const char *digits, uint8_t *into, uint64_t room) {
    if (length > room / 2)
        length = room / 2;
    for (size_t i = 0; i < length; i++) {
        into[2 * i] = (uint8_t)digits[from[i] >> 4];
        into[2 * i + 1] = (uint8_t)digits[from[i] & 15];
    }
    return (int32_t)(2 * length);
}

/* Tells something about a line, and gives the length of that. */
int32_t bloodgate_tls_fact(int32_t line, int32_t which, uint8_t *into, uint64_t room) {
    struct line *l = line_of(line);
    if (!l)
        return -1;
    if (which == NAME)
        return copy(SSL_get_servername(l->ssl, TLSEXT_NAMETYPE_host_name), into, room);
    if (which == VERSION)
        return copy(SSL_get_version(l->ssl), into, room);
    if (which == CIPHER) {
        const SSL_CIPHER *cipher = SSL_get_current_cipher(l->ssl);
        return copy(cipher ? SSL_CIPHER_get_name(cipher) : NULL, into, room);
    }
    if (which == GROUP) {
        uint16_t group = SSL_get_group_id(l->ssl);
        /* The names that OpenSSL gives them. */
        return copy(group == SSL_GROUP_SECP256R1   ? "prime256v1"
                    : group == SSL_GROUP_SECP384R1 ? "secp384r1"
                                                   : SSL_get_group_name(group),
                    into, room);
    }
    if (which == PROTOCOL) {
        const uint8_t *name;
        unsigned length;
        SSL_get0_alpn_selected(l->ssl, &name, &length);
        if (length > room)
            length = 0;
        if (length)
            memcpy(into, name, length);
        return (int32_t)length;
    }
    X509 *one = SSL_get_peer_certificate(l->ssl);
    if (!one)
        return 0;
    int32_t result = 0;
    if (which == SUBJECT || which == ISSUER) {
        BIO *bio = BIO_new(BIO_s_mem());
        const uint8_t *text;
        size_t length;
        X509_NAME *name = which == SUBJECT ? X509_get_subject_name(one) : X509_get_issuer_name(one);
        if (bio && X509_NAME_print_ex(bio, name, 0, XN_FLAG_RFC2253) >= 0 && BIO_mem_contents(bio, &text, &length)) {
            result = (int32_t)(length < room ? length : room);
            if (result)
                memcpy(into, text, (size_t)result);
        }
        BIO_free(bio);
    } else if (which == SERIAL) {
        const ASN1_INTEGER *number = X509_get0_serialNumber(one);
        result = hex(ASN1_STRING_get0_data(number), (size_t)ASN1_STRING_length(number), "0123456789ABCDEF", into, room);
    } else if (which == PRINT) {
        uint8_t digest[SHA_DIGEST_LENGTH];
        unsigned length;
        if (X509_digest(one, EVP_sha1(), digest, &length) == 1)
            result = hex(digest, length, "0123456789abcdef", into, room);
    }
    X509_free(one);
    ERR_clear_error();
    return result;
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

/* The other side shall see that something is missing: nobody says goodbye. */
int32_t bloodgate_tls_cut(int32_t line) {
    struct line *l = line_of(line);
    if (!l)
        return -1;
    l->ending = 2;
    return 0;
}

/* Whether what comes first on a socket is text, such as a request of somebody who does not speak TLS. */
int32_t bloodgate_tls_begins(int32_t fd) {
    uint8_t first;
    ssize_t n = recv(fd, &first, 1, MSG_PEEK | MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return BLOCKED;
    return n <= 0 ? FAILED : first >= 'A' && first <= 'Z';
}

/* Gives a line back. The socket stays open. */
int32_t bloodgate_tls_close(int32_t line) {
    struct line *l = line_of(line);
    if (!l)
        return -1;
    bloodgate_tls_end(line);
    SSL_free(l->ssl);
    let_go(l->side);
    if (l->chosen >= 0)
        let_go(l->chosen);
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

static X509 *first_of(const uint8_t *chain, uint64_t length) {
    BIO *bio = length > INT_MAX ? NULL : BIO_new_mem_buf(chain, (int)length);
    X509 *one = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
    BIO_free(bio);
    return one;
}

/* From when on a certificate is good, in seconds since 1970, or -1. */
int64_t bloodgate_tls_starts(const uint8_t *chain, uint64_t length) {
    X509 *one = first_of(chain, length);
    int64_t from = -1;
    if (one && !ASN1_TIME_to_posix(X509_get0_notBefore(one), &from))
        from = -1;
    X509_free(one);
    ERR_clear_error();
    return from;
}

static int64_t give(const uint8_t *bytes, size_t length, uint8_t *into, uint64_t room) {
    if (length > room)
        return FAILED;
    memcpy(into, bytes, length);
    return (int64_t)length;
}

/* What the first certificate of a chain says: its names with a line for each, the number of the key that has signed it, or its serial number. */
int64_t bloodgate_tls_about(const uint8_t *chain, uint64_t length, int32_t which, uint8_t *into, uint64_t room) {
    X509 *one = first_of(chain, length);
    int64_t result = FAILED;
    if (one && which == 0) {
        GENERAL_NAMES *names = X509_get_ext_d2i(one, NID_subject_alt_name, NULL, NULL);
        uint64_t used = 0;
        for (size_t i = 0; names && i < sk_GENERAL_NAME_num(names); i++) {
            const GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
            if (name->type != GEN_DNS)
                continue;
            size_t size = (size_t)ASN1_STRING_length(name->d.dNSName);
            if (size >= room - used)
                break;
            memcpy(into + used, ASN1_STRING_get0_data(name->d.dNSName), size);
            into[used + size] = '\n';
            used += size + 1;
        }
        GENERAL_NAMES_free(names);
        result = (int64_t)used;
    } else if (one && which == 1) {
        const ASN1_OCTET_STRING *id = X509_get0_authority_key_id(one);
        if (id)
            result = give(ASN1_STRING_get0_data(id), (size_t)ASN1_STRING_length(id), into, room);
    } else if (one && which == 2) {
        uint8_t *der = NULL;
        int size = i2d_ASN1_INTEGER(X509_get0_serialNumber(one), &der);
        /* Without its type and its length, which take a byte each, because no serial number is longer than 21 bytes. */
        if (size > 2 && size < 130)
            result = give(der + 2, (size_t)size - 2, into, room);
        OPENSSL_free(der);
    }
    X509_free(one);
    ERR_clear_error();
    return result;
}

static EVP_PKEY *key_in(const uint8_t *key, uint64_t length) {
    BIO *bio = length > INT_MAX ? NULL : BIO_new_mem_buf(key, (int)length);
    EVP_PKEY *read = bio ? PEM_read_bio_PrivateKey(bio, NULL, NULL, (void *)"") : NULL;
    BIO_free(bio);
    return read;
}

/* Makes a key on the curve P-256, as a text. */
int64_t bloodgate_tls_new_key(uint8_t *into, uint64_t room) {
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EVP_PKEY *whole = EVP_PKEY_new();
    BIO *bio = BIO_new(BIO_s_mem());
    int64_t result = FAILED;
    const uint8_t *text;
    size_t length;
    if (key && whole && bio && EC_KEY_generate_key(key) && EVP_PKEY_set1_EC_KEY(whole, key) &&
        PEM_write_bio_PrivateKey(bio, whole, NULL, NULL, 0, NULL, NULL) && BIO_mem_contents(bio, &text, &length))
        result = give(text, length, into, room);
    BIO_free(bio);
    EVP_PKEY_free(whole);
    EC_KEY_free(key);
    ERR_clear_error();
    return result;
}

/* The point of such a key that everybody may know: both of its numbers, with 32 bytes each. */
int64_t bloodgate_tls_public(const uint8_t *key, uint64_t length, uint8_t *into, uint64_t room) {
    EVP_PKEY *whole = key_in(key, length);
    const EC_KEY *own = whole ? EVP_PKEY_get0_EC_KEY(whole) : NULL;
    uint8_t point[65];
    int64_t result = FAILED;
    if (own && EC_GROUP_get_curve_name(EC_KEY_get0_group(own)) == NID_X9_62_prime256v1 &&
        EC_POINT_point2oct(EC_KEY_get0_group(own), EC_KEY_get0_public_key(own), POINT_CONVERSION_UNCOMPRESSED, point, sizeof point, NULL) == sizeof point)
        result = give(point + 1, sizeof point - 1, into, room);
    EVP_PKEY_free(whole);
    ERR_clear_error();
    return result;
}

/* Signs a text with such a key as ES256 wants it (RFC 7518, 3.4): two numbers with 32 bytes each. */
int64_t bloodgate_tls_sign(const uint8_t *key, uint64_t length, const uint8_t *text, uint64_t text_length, uint8_t *into, uint64_t room) {
    EVP_PKEY *whole = key_in(key, length);
    const EC_KEY *own = whole ? EVP_PKEY_get0_EC_KEY(whole) : NULL;
    uint8_t hash[SHA256_DIGEST_LENGTH], both[64];
    SHA256(text, text_length, hash);
    ECDSA_SIG *sign = own ? ECDSA_do_sign(hash, sizeof hash, own) : NULL;
    int64_t result = FAILED;
    if (sign && BN_bn2bin_padded(both, 32, ECDSA_SIG_get0_r(sign)) && BN_bn2bin_padded(both + 32, 32, ECDSA_SIG_get0_s(sign)))
        result = give(both, sizeof both, into, room);
    ECDSA_SIG_free(sign);
    EVP_PKEY_free(whole);
    ERR_clear_error();
    return result;
}

/* Asks for a certificate with this key for these names, of which each has a line (RFC 2986), in DER. */
int64_t bloodgate_tls_request(const uint8_t *key, uint64_t length, const uint8_t *names, uint64_t names_length, uint8_t *into, uint64_t room) {
    EVP_PKEY *whole = key_in(key, length);
    X509_REQ *request = X509_REQ_new();
    GENERAL_NAMES *all = GENERAL_NAMES_new();
    X509_EXTENSIONS *more = sk_X509_EXTENSION_new_null();
    int is_good = whole && request && all && more;
    for (uint64_t from = 0, at = 0; is_good && at <= names_length; at++) {
        if (at < names_length && names[at] != '\n')
            continue;
        if (at > from) {
            GENERAL_NAME *name = GENERAL_NAME_new();
            ASN1_IA5STRING *text = ASN1_IA5STRING_new();
            is_good = name && text && at - from < 254 && ASN1_STRING_set(text, names + from, (int)(at - from));
            if (is_good) {
                GENERAL_NAME_set0_value(name, GEN_DNS, text);
                is_good = sk_GENERAL_NAME_push(all, name) != 0;
            } else {
                ASN1_IA5STRING_free(text);
            }
            if (!is_good)
                GENERAL_NAME_free(name);
        }
        from = at + 1;
    }
    X509_EXTENSION *extension = is_good && sk_GENERAL_NAME_num(all) ? X509V3_EXT_i2d(NID_subject_alt_name, 0, all) : NULL;
    if (extension && !sk_X509_EXTENSION_push(more, extension)) {
        X509_EXTENSION_free(extension);
        extension = NULL;
    }
    int64_t result = FAILED;
    uint8_t *der = NULL;
    if (extension && X509_REQ_set_version(request, 0) && X509_REQ_set_pubkey(request, whole) && X509_REQ_add_extensions(request, more) &&
        X509_REQ_sign(request, whole, EVP_sha256())) {
        int size = i2d_X509_REQ(request, &der);
        if (size > 0)
            result = give(der, (size_t)size, into, room);
    }
    OPENSSL_free(der);
    sk_X509_EXTENSION_pop_free(more, X509_EXTENSION_free);
    GENERAL_NAMES_free(all);
    X509_REQ_free(request);
    EVP_PKEY_free(whole);
    ERR_clear_error();
    return result;
}
