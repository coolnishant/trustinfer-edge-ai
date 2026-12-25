#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <string.h>
#include <model_guard_ta.h>

#define OBJ_MEK_ID "trustinfer_mek"
#define OBJ_SVN_ID "trustinfer_svn"
#define MAGIC_TINF 0x54494E46u

static TEE_Result store_obj(const char *id, const void *buf, size_t len)
{
    TEE_ObjectHandle obj = TEE_HANDLE_NULL;
    TEE_Result res = TEE_CreatePersistentObject(
        TEE_STORAGE_PRIVATE, id, strlen(id),
        TEE_DATA_FLAG_ACCESS_WRITE | TEE_DATA_FLAG_OVERWRITE,
        TEE_HANDLE_NULL, buf, len, &obj);
    if (res == TEE_SUCCESS) TEE_CloseObject(obj);
    return res;
}

static TEE_Result load_obj(const char *id, void *buf, size_t len)
{
    TEE_ObjectHandle obj = TEE_HANDLE_NULL;
    size_t n = 0;
    TEE_Result res = TEE_OpenPersistentObject(
        TEE_STORAGE_PRIVATE, id, strlen(id), TEE_DATA_FLAG_ACCESS_READ, &obj);
    if (res != TEE_SUCCESS) return res;
    res = TEE_ReadObjectData(obj, buf, len, &n);
    TEE_CloseObject(obj);
    return (res == TEE_SUCCESS && n == len) ? TEE_SUCCESS : TEE_ERROR_CORRUPT_OBJECT;
}

static TEE_Result cmd_provision(uint32_t pt, TEE_Param p[4])
{
    if (pt != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_VALUE_INPUT,
                              TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE) ||
        p[0].memref.size != MG_AES_KEY_LEN)
        return TEE_ERROR_BAD_PARAMETERS;
    TEE_Result res = store_obj(OBJ_MEK_ID, p[0].memref.buffer, MG_AES_KEY_LEN);
    if (res != TEE_SUCCESS) return res;
    uint32_t svn = p[1].value.a;
    return store_obj(OBJ_SVN_ID, &svn, sizeof(svn));
}

static TEE_Result cmd_verify_unwrap(uint32_t pt, TEE_Param p[4])
{
    if (pt != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_MEMREF_INPUT,
                              TEE_PARAM_TYPE_MEMREF_OUTPUT, TEE_PARAM_TYPE_NONE) ||
        p[0].memref.size != sizeof(mg_model_header_t))
        return TEE_ERROR_BAD_PARAMETERS;

    const mg_model_header_t *hdr = (const mg_model_header_t *)p[0].memref.buffer;
    if (hdr->magic != MAGIC_TINF || p[1].memref.size != hdr->ciphertext_len)
        return TEE_ERROR_BAD_FORMAT;

    uint32_t stored_svn = 0;
    uint8_t mek[MG_AES_KEY_LEN] = {0};
    TEE_Result res = load_obj(OBJ_SVN_ID, &stored_svn, sizeof(stored_svn));
    if (res != TEE_SUCCESS) return res;
    if (hdr->svn < stored_svn) return TEE_ERROR_SECURITY;
    res = load_obj(OBJ_MEK_ID, mek, sizeof(mek));
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    TEE_OperationHandle op = TEE_HANDLE_NULL, hop = TEE_HANDLE_NULL;
    TEE_Attribute attr;
    size_t out_len = p[2].memref.size, dlen = MG_SHA256_LEN;
    uint8_t digest[MG_SHA256_LEN] = {0};

    if ((res = TEE_AllocateTransientObject(TEE_TYPE_AES, 256, &key)) != TEE_SUCCESS) goto out;
    TEE_InitRefAttribute(&attr, TEE_ATTR_SECRET_VALUE, mek, sizeof(mek));
    if ((res = TEE_PopulateTransientObject(key, &attr, 1)) != TEE_SUCCESS) goto out;
    if ((res = TEE_AllocateOperation(&op, TEE_ALG_AES_GCM, TEE_MODE_DECRYPT, 256)) != TEE_SUCCESS) goto out;
    if ((res = TEE_SetOperationKey(op, key)) != TEE_SUCCESS) goto out;
    if ((res = TEE_AEInit(op, hdr->iv, MG_GCM_IV_LEN, MG_GCM_TAG_LEN * 8, 0, hdr->ciphertext_len)) != TEE_SUCCESS) goto out;
    if ((res = TEE_AEDecryptFinal(op, p[1].memref.buffer, p[1].memref.size,
                                  p[2].memref.buffer, &out_len, hdr->tag, MG_GCM_TAG_LEN)) != TEE_SUCCESS) goto out;

    if ((res = TEE_AllocateOperation(&hop, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0)) != TEE_SUCCESS) goto out;
    if ((res = TEE_DigestDoFinal(hop, p[2].memref.buffer, out_len, digest, &dlen)) != TEE_SUCCESS) goto out;
    if (TEE_MemCompare(digest, hdr->plaintext_sha256, MG_SHA256_LEN) != 0) { res = TEE_ERROR_SECURITY; goto out; }

    if (hdr->svn > stored_svn) { uint32_t ns = hdr->svn; store_obj(OBJ_SVN_ID, &ns, sizeof(ns)); }
    p[2].memref.size = out_len;
out:
    TEE_MemFill(mek, 0, sizeof(mek));
    if (hop != TEE_HANDLE_NULL) TEE_FreeOperation(hop);
    if (op != TEE_HANDLE_NULL) TEE_FreeOperation(op);
    if (key != TEE_HANDLE_NULL) TEE_FreeTransientObject(key);
    return res;
}

static TEE_Result cmd_attest(uint32_t pt, TEE_Param p[4])
{
    if (pt != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_MEMREF_INPUT,
                              TEE_PARAM_TYPE_MEMREF_OUTPUT, TEE_PARAM_TYPE_VALUE_INPUT) ||
        p[0].memref.size != MG_SHA256_LEN || p[1].memref.size != MG_NONCE_LEN ||
        p[2].memref.size < MG_SHA256_LEN)
        return TEE_ERROR_BAD_PARAMETERS;

    uint8_t mek[MG_AES_KEY_LEN] = {0};
    TEE_Result res = load_obj(OBJ_MEK_ID, mek, sizeof(mek));
    if (res != TEE_SUCCESS) return res;

    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    TEE_OperationHandle op = TEE_HANDLE_NULL;
    TEE_Attribute attr;
    size_t mac_len = p[2].memref.size; uint32_t svn = p[3].value.a;

    if ((res = TEE_AllocateTransientObject(TEE_TYPE_HMAC_SHA256, 256, &key)) != TEE_SUCCESS) goto out;
    TEE_InitRefAttribute(&attr, TEE_ATTR_SECRET_VALUE, mek, sizeof(mek));
    if ((res = TEE_PopulateTransientObject(key, &attr, 1)) != TEE_SUCCESS) goto out;
    if ((res = TEE_AllocateOperation(&op, TEE_ALG_HMAC_SHA256, TEE_MODE_MAC, 256)) != TEE_SUCCESS) goto out;
    if ((res = TEE_SetOperationKey(op, key)) != TEE_SUCCESS) goto out;

    TEE_MACInit(op, NULL, 0);
    TEE_MACUpdate(op, p[0].memref.buffer, MG_SHA256_LEN);
    TEE_MACUpdate(op, &svn, sizeof(svn));
    res = TEE_MACComputeFinal(op, p[1].memref.buffer, MG_NONCE_LEN, p[2].memref.buffer, &mac_len);
    if (res == TEE_SUCCESS) p[2].memref.size = mac_len;
out:
    TEE_MemFill(mek, 0, sizeof(mek));
    if (op != TEE_HANDLE_NULL) TEE_FreeOperation(op);
    if (key != TEE_HANDLE_NULL) TEE_FreeTransientObject(key);
    return res;
}

TEE_Result TA_CreateEntryPoint(void) { return TEE_SUCCESS; }
void TA_DestroyEntryPoint(void) {}
TEE_Result TA_OpenSessionEntryPoint(uint32_t pt, TEE_Param p[4], void **ctx) { (void)pt; (void)p; (void)ctx; return TEE_SUCCESS; }
void TA_CloseSessionEntryPoint(void *ctx) { (void)ctx; }
TEE_Result TA_InvokeCommandEntryPoint(void *ctx, uint32_t cmd, uint32_t pt, TEE_Param p[4])
{
    (void)ctx;
    if (cmd == TA_MODEL_GUARD_CMD_PROVISION) return cmd_provision(pt, p);
    if (cmd == TA_MODEL_GUARD_CMD_VERIFY_UNWRAP) return cmd_verify_unwrap(pt, p);
    if (cmd == TA_MODEL_GUARD_CMD_ATTEST) return cmd_attest(pt, p);
    return TEE_ERROR_NOT_SUPPORTED;
}
