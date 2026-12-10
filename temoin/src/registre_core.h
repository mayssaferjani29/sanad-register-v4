// Sanad witness logger: signed, hash-chained event log.
// Pure C/C++ and mbedTLS only (no Arduino), so it also builds and is tested on a PC.
//
// One record = one text line:
//   SANAD1|seq|utc|time_src|boot|ms|rssi|snr|origin|message|prev_hash|hash|signature
// - the first 11 fields are the "canonical" text;
// - hash      = SHA-256 of the canonical text (64 hex);
// - signature = ECDSA P-256 over the canonical text, raw r||s (128 hex),
//               the format the browser's WebCrypto checks directly.
// prev_hash of the first record is 64 zeros.
#pragma once
#include <stddef.h>
#include <stdint.h>

#define RC_VERSION "SANAD1"
#define RC_HASH_HEX 64
#define RC_SIG_HEX 128
#define RC_MSG_MAX 120
#define RC_LIGNE_MAX 420

typedef int (*rc_rng_t)(void *ctx, unsigned char *out, size_t len);

typedef struct {
  uint8_t d[32];  // private key
  uint8_t q[65];  // public key, uncompressed point (0x04 || X || Y)
} RcCle;

// Result codes
enum {
  RC_OK = 0,
  RC_ERR_FORMAT = 1,     // line cannot be read
  RC_ERR_HASH = 2,       // text changed after it was written
  RC_ERR_SIGNATURE = 3,  // not signed by this witness
  RC_ERR_CHAINE = 4,     // prev_hash does not match the record before
  RC_ERR_CRYPTO = 5,
  RC_ERR_TAILLE = 6
};

int rc_cle_generer(RcCle *cle, rc_rng_t rng, void *ctx);
int rc_cle_verifier(const RcCle *cle, rc_rng_t rng, void *ctx);  // public key matches private key
void rc_empreinte(const uint8_t q[65], char out[17]);  // first 8 bytes of SHA-256(q), hex

void rc_hex(const uint8_t *in, size_t n, char *out);  // out: 2n+1 chars
int rc_unhex(const char *in, uint8_t *out, size_t n);  // 0 if ok
void rc_sha256(const void *in, size_t n, uint8_t out[32]);

// Replace '|' and control characters, trim, limit length.
void rc_nettoyer(const char *in, char *out, size_t taille);

// Build and sign a record. prev_hex: 64 hex. Writes the full line (no newline) into ligne
// and the record's hash into hash_hex (65 chars). Returns RC_OK or an error.
int rc_ligne(char *ligne, size_t taille, uint32_t seq, const char *utc, const char *tsrc,
             uint32_t boot, uint32_t ms, int rssi, float snr, const char *origine,
             const char *message, const char *prev_hex, const RcCle *cle, rc_rng_t rng,
             void *ctx, char hash_hex[65]);

// Check one record against the public key. If prev_attendu is not NULL, also checks the chain.
// Fills seq and hash_hex when the format is readable.
int rc_verifier(const char *ligne, const uint8_t q[65], const char *prev_attendu,
                uint32_t *seq, char hash_hex[65]);

// Read seq and hash from a line without checking anything (used at start-up).
int rc_lire_fin(const char *ligne, uint32_t *seq, char hash_hex[65]);

const char *rc_texte_erreur(int code);
