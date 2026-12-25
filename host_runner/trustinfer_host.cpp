#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <vector>

extern "C" {
#include <tee_client_api.h>
#include "model_guard_ta.h"
}

static std::vector<uint8_t> read_file(const char *path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) { std::cerr << "Failed to open: " << path << "\n"; std::exit(1); }
    std::vector<uint8_t> buf(f.tellg());
    f.seekg(0);
    f.read(reinterpret_cast<char *>(buf.data()), buf.size());
    return buf;
}

int main() {
    auto mek = read_file("/mnt/host/artifacts/dev_mek.bin");
    auto hdr_bytes = read_file("/mnt/host/artifacts/header.bin");
    auto ct = read_file("/mnt/host/artifacts/mobilenet_v3_int8.ct");

    TEEC_Context ctx{};
    TEEC_Session sess{};
    TEEC_UUID uuid = TA_MODEL_GUARD_UUID;
    uint32_t err_origin = 0;

    TEEC_Result res = TEEC_InitializeContext(nullptr, &ctx);
    if (res != TEEC_SUCCESS) { std::printf("InitContext failed: 0x%x\n", res); return 1; }

    res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC, nullptr, nullptr, &err_origin);
    if (res != TEEC_SUCCESS) { std::printf("OpenSession failed: 0x%x (orig %u)\n", res, err_origin); return 1; }

    // 1. Provision MEK + initial SVN=1
    TEEC_Operation op{};
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_VALUE_INPUT, TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = mek.data();
    op.params[0].tmpref.size = mek.size();
    op.params[1].value.a = 1;
    res = TEEC_InvokeCommand(&sess, TA_MODEL_GUARD_CMD_PROVISION, &op, &err_origin);
    std::printf("[1/4] Provision MEK + SVN=1: 0x%x (%s)\n", res, res == TEEC_SUCCESS ? "PASS" : "FAIL");

    // 2. Verify & Decrypt INT8 ONNX model into RAM
    std::vector<uint8_t> pt(ct.size(), 0);
    op = {};
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE);
    op.params[0].tmpref.buffer = hdr_bytes.data();
    op.params[0].tmpref.size = hdr_bytes.size();
    op.params[1].tmpref.buffer = ct.data();
    op.params[1].tmpref.size = ct.size();
    op.params[2].tmpref.buffer = pt.data();
    op.params[2].tmpref.size = pt.size();

    auto t0 = std::chrono::steady_clock::now();
    res = TEEC_InvokeCommand(&sess, TA_MODEL_GUARD_CMD_VERIFY_UNWRAP, &op, &err_origin);
    auto ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    std::printf("[2/4] Verify & Unwrap (%zu bytes) in %.2f ms: 0x%x (%s)\n",
                op.params[2].tmpref.size, ms, res, res == TEEC_SUCCESS ? "PASS" : "FAIL");

    // 3. Request Signed Attestation Quote
    auto *hdr = reinterpret_cast<mg_model_header_t *>(hdr_bytes.data());
    uint8_t nonce[MG_NONCE_LEN] = {0xA5};
    uint8_t quote[MG_SHA256_LEN] = {0};
    op = {};
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT, TEEC_VALUE_INPUT);
    op.params[0].tmpref.buffer = hdr->plaintext_sha256;
    op.params[0].tmpref.size = MG_SHA256_LEN;
    op.params[1].tmpref.buffer = nonce;
    op.params[1].tmpref.size = MG_NONCE_LEN;
    op.params[2].tmpref.buffer = quote;
    op.params[2].tmpref.size = sizeof(quote);
    op.params[3].value.a = hdr->svn;
    res = TEEC_InvokeCommand(&sess, TA_MODEL_GUARD_CMD_ATTEST, &op, &err_origin);
    std::printf("[3/4] Attestation Quote: 0x%x (%s) HMAC=", res, res == TEEC_SUCCESS ? "PASS" : "FAIL");
    for (int i = 0; i < 8; ++i) std::printf("%02x", quote[i]);
    std::printf("...\n");

    // 4. Negative Test: Tampered ciphertext must fail closed
    ct[ct.size() / 2] ^= 0xFF;
    op = {};
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE);
    op.params[0].tmpref.buffer = hdr_bytes.data();
    op.params[0].tmpref.size = hdr_bytes.size();
    op.params[1].tmpref.buffer = ct.data();
    op.params[1].tmpref.size = ct.size();
    op.params[2].tmpref.buffer = pt.data();
    op.params[2].tmpref.size = pt.size();
    res = TEEC_InvokeCommand(&sess, TA_MODEL_GUARD_CMD_VERIFY_UNWRAP, &op, &err_origin);
    std::printf("[4/4] Tamper Detection (1-byte flip): 0x%x (%s)\n",
                res, res != TEEC_SUCCESS ? "PASS - REJECTED" : "FAIL");

    // Zero-wipe plaintext weights in RAM
    volatile uint8_t *vp = pt.data();
    for (size_t i = 0; i < pt.size(); ++i) vp[i] = 0;

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);
    return 0;
}
