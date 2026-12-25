#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <vector>

#include <onnxruntime_cxx_api.h>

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

    if (TEEC_InitializeContext(nullptr, &ctx) != TEEC_SUCCESS ||
        TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC, nullptr, nullptr, &err_origin) != TEEC_SUCCESS) {
        std::cerr << "TEE session open failed\n";
        return 1;
    }

    // 1. Provision MEK + SVN=1
    TEEC_Operation op{};
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_VALUE_INPUT, TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref = {mek.data(), mek.size()};
    op.params[1].value.a = 1;
    TEEC_InvokeCommand(&sess, TA_MODEL_GUARD_CMD_PROVISION, &op, &err_origin);

    // 2. Decrypt & verify model inside Secure World -> RAM buffer
    std::vector<uint8_t> pt(ct.size(), 0);
    op = {};
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE);
    op.params[0].tmpref = {hdr_bytes.data(), hdr_bytes.size()};
    op.params[1].tmpref = {ct.data(), ct.size()};
    op.params[2].tmpref = {pt.data(), pt.size()};

    auto t0 = std::chrono::steady_clock::now();
    TEEC_Result res = TEEC_InvokeCommand(&sess, TA_MODEL_GUARD_CMD_VERIFY_UNWRAP, &op, &err_origin);
    double tee_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    if (res != TEEC_SUCCESS) { std::printf("TEE unwrap failed: 0x%x\n", res); return 1; }

    // 3. Load ONNX Runtime session directly from RAM (zero disk writes)
    auto t1 = std::chrono::steady_clock::now();
    Ort::Env env(ORT_LOGGING_LEVEL_WARNING, "TrustInfer");
    Ort::SessionOptions opts;
    opts.SetIntraOpNumThreads(2);
    opts.SetGraphOptimizationLevel(GraphOptimizationLevel::ORT_ENABLE_ALL);
    Ort::Session session(env, pt.data(), op.params[2].tmpref.size, opts);
    double ort_load_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t1).count();

    // Immediately zero-wipe decrypted model buffer in RAM
    volatile uint8_t *vp = pt.data();
    for (size_t i = 0; i < pt.size(); ++i) vp[i] = 0;

    // 4. Run MobileNetV3-Small INT8 inference on ARM64
    std::array<int64_t, 4> shape{1, 3, 224, 224};
    std::vector<float> input_vals(1 * 3 * 224 * 224, 0.5f);
    Ort::MemoryInfo mem = Ort::MemoryInfo::CreateCpu(OrtArenaAllocator, OrtMemTypeDefault);
    Ort::Value in_tensor = Ort::Value::CreateTensor<float>(mem, input_vals.data(), input_vals.size(), shape.data(), shape.size());
    const char *in_names[] = {"input"};
    const char *out_names[] = {"output"};

    // 1 warmup + 3 timed runs
    session.Run(Ort::RunOptions{nullptr}, in_names, &in_tensor, 1, out_names, 1);
    auto t2 = std::chrono::steady_clock::now();
    constexpr int kRuns = 3;
    int top_class = -1;
    float top_logit = -1e9f;
    for (int r = 0; r < kRuns; ++r) {
        auto out = session.Run(Ort::RunOptions{nullptr}, in_names, &in_tensor, 1, out_names, 1);
        const float *logits = out[0].GetTensorData<float>();
        auto it = std::max_element(logits, logits + 1000);
        top_class = static_cast<int>(it - logits);
        top_logit = *it;
    }
    double inf_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t2).count() / kRuns;

    std::printf("=== TrustInfer ARM64 End-to-End Result ===\n");
    std::printf("TEE Verify+Decrypt (2.59 MB) : %.2f ms\n", tee_ms);
    std::printf("ORT RAM Session Init         : %.2f ms\n", ort_load_ms);
    std::printf("INT8 Inference (avg %d runs) : %.2f ms | top_class=%d (logit=%.3f)\n", kRuns, inf_ms, top_class, top_logit);

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);
    return 0;
}
