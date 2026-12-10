#include "registre_core.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mbedtls/bignum.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/md.h"

static const char ZEROS[] = "0000000000000000000000000000000000000000000000000000000000000000";

void rc_sha256(const void *in, size_t n, uint8_t out[32]) {
  mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), (const unsigned char *)in, n, out);
}

void rc_hex(const uint8_t *in, size_t n, char *out) {
  static const char H[] = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    out[2 * i] = H[in[i] >> 4];
    out[2 * i + 1] = H[in[i] & 15];
  }
  out[2 * n] = '\0';
}

static int val_hex(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

int rc_unhex(const char *in, uint8_t *out, size_t n) {
  for (size_t i = 0; i < n; i++) {
    int a = val_hex(in[2 * i]), b = val_hex(in[2 * i + 1]);
    if (a < 0 || b < 0) return -1;
    out[i] = (uint8_t)(a * 16 + b);
  }
  return 0;
}

static int est_hex(const char *s, size_t n) {
  for (size_t i = 0; i < n; i++)
    if (val_hex(s[i]) < 0) return 0;
  return 1;
}

void rc_empreinte(const uint8_t q[65], char out[17]) {
  uint8_t h[32];
  rc_sha256(q, 65, h);
  rc_hex(h, 8, out);
}

void rc_nettoyer(const char *in, char *out, size_t taille) {
  size_t j = 0;
  while (*in && isspace((unsigned char)*in)) in++;
  for (; *in && j + 1 < taille && j < RC_MSG_MAX; in++) {
    unsigned char c = (unsigned char)*in;
    out[j++] = (c == '|' || c < 32 || c > 126) ? '_' : (char)c;
  }
  while (j > 0 && (out[j - 1] == '_' || out[j - 1] == ' ')) j--;  // trailing newline -> '_'
  out[j] = '\0';
  if (j == 0 && taille > 1) {
    out[0] = '-';
    out[1] = '\0';
  }
}

int rc_cle_generer(RcCle *cle, rc_rng_t rng, void *ctx) {
  mbedtls_ecp_group grp;
  mbedtls_mpi d;
  mbedtls_ecp_point q;
  mbedtls_ecp_group_init(&grp);
  mbedtls_mpi_init(&d);
  mbedtls_ecp_point_init(&q);
  size_t lg = 0;
  int r = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
  if (!r) r = mbedtls_ecp_gen_keypair(&grp, &d, &q, rng, ctx);
  if (!r) r = mbedtls_mpi_write_binary(&d, cle->d, 32);
  if (!r) r = mbedtls_ecp_point_write_binary(&grp, &q, MBEDTLS_ECP_PF_UNCOMPRESSED, &lg, cle->q, 65);
  if (!r && lg != 65) r = -1;
  mbedtls_ecp_point_free(&q);
  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);
  return r ? RC_ERR_CRYPTO : RC_OK;
}

// Signs then verifies a fixed text: proves that d and q belong together.
static int signer(const RcCle *cle, const uint8_t h[32], uint8_t sig[64], rc_rng_t rng, void *ctx);
static int verifier_sig(const uint8_t q[65], const uint8_t h[32], const uint8_t sig[64]);

int rc_cle_verifier(const RcCle *cle, rc_rng_t rng, void *ctx) {
  uint8_t h[32], sig[64];
  rc_sha256("sanad", 5, h);
  if (signer(cle, h, sig, rng, ctx) != 0) return RC_ERR_CRYPTO;
  return verifier_sig(cle->q, h, sig) == 0 ? RC_OK : RC_ERR_SIGNATURE;
}

static int signer(const RcCle *cle, const uint8_t h[32], uint8_t sig[64], rc_rng_t rng, void *ctx) {
  mbedtls_ecp_group grp;
  mbedtls_mpi d, r, s;
  mbedtls_ecp_group_init(&grp);
  mbedtls_mpi_init(&d);
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);
  int e = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
  if (!e) e = mbedtls_mpi_read_binary(&d, cle->d, 32);
  if (!e) e = mbedtls_ecdsa_sign(&grp, &r, &s, &d, h, 32, rng, ctx);
  if (!e) e = mbedtls_mpi_write_binary(&r, sig, 32);
  if (!e) e = mbedtls_mpi_write_binary(&s, sig + 32, 32);
  mbedtls_mpi_free(&s);
  mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);
  return e;
}

static int verifier_sig(const uint8_t q[65], const uint8_t h[32], const uint8_t sig[64]) {
  mbedtls_ecp_group grp;
  mbedtls_ecp_point Q;
  mbedtls_mpi r, s;
  mbedtls_ecp_group_init(&grp);
  mbedtls_ecp_point_init(&Q);
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);
  int e = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
  if (!e) e = mbedtls_ecp_point_read_binary(&grp, &Q, q, 65);
  if (!e) e = mbedtls_ecp_check_pubkey(&grp, &Q);
  if (!e) e = mbedtls_mpi_read_binary(&r, sig, 32);
  if (!e) e = mbedtls_mpi_read_binary(&s, sig + 32, 32);
  if (!e) e = mbedtls_ecdsa_verify(&grp, h, 32, &Q, &r, &s);
  mbedtls_mpi_free(&s);
  mbedtls_mpi_free(&r);
  mbedtls_ecp_point_free(&Q);
  mbedtls_ecp_group_free(&grp);
  return e;
}

int rc_ligne(char *ligne, size_t taille, uint32_t seq, const char *utc, const char *tsrc,
             uint32_t boot, uint32_t ms, int rssi, float snr, const char *origine,
             const char *message, const char *prev_hex, const RcCle *cle, rc_rng_t rng,
             void *ctx, char hash_hex[65]) {
  char msg[RC_MSG_MAX + 1];
  rc_nettoyer(message, msg, sizeof(msg));
  if (prev_hex == NULL) prev_hex = ZEROS;
  if (strlen(prev_hex) != RC_HASH_HEX || !est_hex(prev_hex, RC_HASH_HEX)) return RC_ERR_FORMAT;

  int n = snprintf(ligne, taille, "%s|%lu|%s|%s|%lu|%lu|%d|%.1f|%s|%s|%s", RC_VERSION,
                   (unsigned long)seq, utc, tsrc, (unsigned long)boot, (unsigned long)ms, rssi,
                   (double)snr, origine, msg, prev_hex);
  if (n < 0 || (size_t)n + 2 + RC_HASH_HEX + RC_SIG_HEX + 1 > taille) return RC_ERR_TAILLE;

  uint8_t h[32], sig[64];
  rc_sha256(ligne, (size_t)n, h);
  if (signer(cle, h, sig, rng, ctx) != 0) return RC_ERR_CRYPTO;
  rc_hex(h, 32, hash_hex);
  char sig_hex[RC_SIG_HEX + 1];
  rc_hex(sig, 64, sig_hex);
  snprintf(ligne + n, taille - n, "|%s|%s", hash_hex, sig_hex);
  return RC_OK;
}

// Splits "canonical|hash|sig". Returns canonical length or -1.
static int decouper(const char *ligne, const char **hash, const char **sig) {
  size_t L = strlen(ligne);
  while (L > 0 && (ligne[L - 1] == '\n' || ligne[L - 1] == '\r')) L--;
  if (L < 2 + RC_HASH_HEX + RC_SIG_HEX + 10) return -1;
  size_t ps = L - RC_SIG_HEX;     // start of signature
  size_t ph = ps - 1 - RC_HASH_HEX;  // start of hash
  if (ligne[ps - 1] != '|' || ligne[ph - 1] != '|') return -1;
  if (!est_hex(ligne + ps, RC_SIG_HEX) || !est_hex(ligne + ph, RC_HASH_HEX)) return -1;
  if (strncmp(ligne, RC_VERSION "|", strlen(RC_VERSION) + 1) != 0) return -1;
  *hash = ligne + ph;
  *sig = ligne + ps;
  return (int)(ph - 1);
}

int rc_lire_fin(const char *ligne, uint32_t *seq, char hash_hex[65]) {
  const char *h, *s;
  int n = decouper(ligne, &h, &s);
  if (n < 0) return RC_ERR_FORMAT;
  if (seq) *seq = (uint32_t)strtoul(ligne + strlen(RC_VERSION) + 1, NULL, 10);
  if (hash_hex) {
    memcpy(hash_hex, h, RC_HASH_HEX);
    hash_hex[RC_HASH_HEX] = '\0';
  }
  return RC_OK;
}

int rc_verifier(const char *ligne, const uint8_t q[65], const char *prev_attendu,
                uint32_t *seq, char hash_hex[65]) {
  const char *h, *s;
  int n = decouper(ligne, &h, &s);
  if (n < 0) return RC_ERR_FORMAT;
  // 11 fields in the canonical text: 10 separators
  int sep = 0;
  for (int i = 0; i < n; i++)
    if (ligne[i] == '|') sep++;
  if (sep != 10) return RC_ERR_FORMAT;
  rc_lire_fin(ligne, seq, hash_hex);

  uint8_t calc[32], lu[32], sig[64];
  rc_sha256(ligne, (size_t)n, calc);
  rc_unhex(h, lu, 32);
  if (memcmp(calc, lu, 32) != 0) return RC_ERR_HASH;
  rc_unhex(s, sig, 64);
  if (verifier_sig(q, calc, sig) != 0) return RC_ERR_SIGNATURE;
  if (prev_attendu) {
    const char *prev = ligne + n - RC_HASH_HEX;
    if (strncmp(prev, prev_attendu, RC_HASH_HEX) != 0) return RC_ERR_CHAINE;
  }
  return RC_OK;
}

const char *rc_texte_erreur(int code) {
  switch (code) {
    case RC_OK: return "ok";
    case RC_ERR_FORMAT: return "unreadable line";
    case RC_ERR_HASH: return "text changed after it was written";
    case RC_ERR_SIGNATURE: return "signature does not match this witness";
    case RC_ERR_CHAINE: return "chain broken (a record was removed or moved)";
    case RC_ERR_CRYPTO: return "crypto error";
    case RC_ERR_TAILLE: return "line too long";
  }
  return "unknown error";
}
