#ifndef MODEL_GUARD_TA_H
#define MODEL_GUARD_TA_H
#include <stdint.h>

#define TA_MODEL_GUARD_UUID \
    { 0x7c9e6679, 0x7425, 0x40de, \
      { 0x94, 0x4b, 0xe0, 0x7f, 0xc1, 0xf9, 0x0a, 0xe7 } }

#define TA_MODEL_GUARD_CMD_PROVISION      0
#define TA_MODEL_GUARD_CMD_VERIFY_UNWRAP  1
#define TA_MODEL_GUARD_CMD_ATTEST         2

#define MG_SHA256_LEN   32
#define MG_AES_KEY_LEN  32
#define MG_GCM_IV_LEN   12
#define MG_GCM_TAG_LEN  16
#define MG_NONCE_LEN    32

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint32_t svn;
    uint8_t  iv[MG_GCM_IV_LEN];
    uint8_t  tag[MG_GCM_TAG_LEN];
    uint8_t  plaintext_sha256[MG_SHA256_LEN];
    uint32_t ciphertext_len;
} mg_model_header_t;
#endif
