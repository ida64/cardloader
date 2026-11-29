/* pkg2.h - Nintendo package2: the kernel and its INI1.
 *
 * Layout: 0x100-byte RSA signature, then a 0x100-byte header encrypted with
 * AES-128-CTR under package2_key_XX (the CTR is the header's own first 16
 * bytes), then up to four sections, each AES-CTR encrypted with a counter
 * from the decrypted header and hashed (SHA-256, of the encrypted bytes) in
 * it. Since 8.0.0 the INI1 sits inside the kernel section; since 17.0.0 the
 * kernel's first branch leads to the word that locates it (fusee's
 * FindInitialProcessBinary).
 *
 * package2_key_XX cannot be obtained through spl: secmon derives it from the
 * master key during boot and spl's key generation never yields it. It comes
 * from a key file dumped from the console (Lockpick_RCM writes
 * sdmc:/switch/prod.keys).
 */
#ifndef PKG2_H
#define PKG2_H

#include <stddef.h>
#include <stdint.h>

#define PKG2_HEADER_SIZE 0x200u /* signature + encrypted header */
#define PKG2_SECTIONS    4u
#define PKG2_KEY_GENERATIONS 32u

typedef struct {
    uint8_t key[PKG2_KEY_GENERATIONS][16];
    uint32_t have; /* bit per generation */
} pkg2_keys_t;

typedef struct {
    uint8_t meta[0x100];  /* decrypted header */
    uint8_t key[16];      /* package2_key_XX that decrypted it */
    unsigned generation;  /* its XX */
    uint32_t section_size[PKG2_SECTIONS];
    size_t total_size;    /* signature + header + sections */
} pkg2_header_t;

enum {
    PKG2_ERR_KEY = -1,    /* no package2_key_XX in the key file decrypts the header */
    PKG2_ERR_FORMAT = -2, /* truncated, or sections out of range */
    PKG2_ERR_HASH = -3,   /* a section does not match its header hash */
    PKG2_ERR_NO_INI1 = -4,
};

/* Reads package2_key_00.. from a prod.keys-style text (name = hex). Returns
 * the number of keys found. */
int pkg2_keys_parse(const char *text, size_t len, pkg2_keys_t *k);

/* Decrypts the header (the first PKG2_HEADER_SIZE bytes of the package)
 * with each available key until one yields the PK21 magic. */
int pkg2_header_open(const uint8_t raw[PKG2_HEADER_SIZE], const pkg2_keys_t *k, pkg2_header_t *h);

/* Verifies and decrypts the kernel section in place, then locates its INI1.
 * pkg2 holds h->total_size bytes; *ini points into it. */
int pkg2_find_ini1(uint8_t *pkg2, size_t len, const pkg2_header_t *h, const uint8_t **ini, size_t *ini_len);

const char *pkg2_strerror(int rc);

#endif /* PKG2_H */
