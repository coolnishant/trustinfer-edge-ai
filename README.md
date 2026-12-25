# TrustInfer: Hardware-Rooted Attested & Encrypted Edge AI on ARM64

**TrustInfer** is a reproducible reference architecture demonstrating **zero-disk, encrypted, and attested Edge AI inference** on ARM64 Linux using **OP-TEE (ARM TrustZone)** and **ONNX Runtime (C++20)**.

Modern automotive and industrial edge deployments ship proprietary quantized neural networks onto field devices where an attacker with flash access or elevated OS privileges can extract model IP, tamper with weights, or roll back a model to an older vulnerable version. TrustInfer enforces hardware-rooted model confidentiality at rest, authenticated decryption inside the Secure World, monotonic anti-rollback protection, and cryptographic inference attestation—without ever writing plaintext weights to disk.

## Architecture

```mermaid
flowchart LR
    subgraph REE["Normal World (Embedded Linux)"]
        A["Encrypted Model (.tmodel / .ct)"] --> B["C++20 Host Runner (libteec)"]
        B --> C["ONNX Runtime (INT8 RAM Session)"]
    end
    subgraph TEE["Secure World (OP-TEE / TrustZone)"]
        D["Model Guard TA (AES-256-GCM + SHA-256)"] --> E["Secure Storage (HUK + SVN Counter)"]
    end
    B <-->|"GP TEE SMC"| D
```

### Key Security Properties
- **Zero Plaintext Disk Footprint:** Encrypted INT8 weights are unwrapped by `ta_model_guard` into ephemeral RAM, passed directly to `Ort::Session(env, ptr, len, opts)`, and zero-wiped immediately after session initialization.
- **Authenticated Decryption & Integrity:** AES-256-GCM 128-bit tag verification plus in-TA SHA-256 digest matching against the model header.
- **Anti-Rollback Protection:** Monotonic Security Version Number (`SVN`) persisted in OP-TEE `TEE_STORAGE_PRIVATE` (encrypted via the device's Hardware Unique Key).
- **Cryptographic Attestation:** Returns an HMAC-SHA256 quote binding `(model_sha256 || svn || caller_nonce)` for remote verification.

## Measured Results (QEMU ARM64 + OP-TEE + ONNX Runtime v1.32.0)

Measured on `qemu-system-aarch64` (`-machine virt,secure=on`, 2 vCPUs) running `MobileNetV3-Small` (INT8, `2,717,464` bytes / `2.59 MB`):

| Stage / Security Check | Measured Result | Status |
| :--- | :--- | :--- |
| **Provision MEK + Initial SVN=1** | `0x0` (`TEE_SUCCESS`) | PASS |
| **TEE Verify + AES-256-GCM Decrypt + SHA-256 (2.59 MB)** | `827.98 ms` *(QEMU SW emulation)* | PASS |
| **ONNX Runtime Zero-Disk RAM Session Init** | `2772.33 ms` | PASS |
| **INT8 Inference Latency (avg 3 runs, ARM64)** | `308.78 ms` (`top_class=892`, `logit=7.061`) | PASS |
| **Attestation Quote (`TA_MODEL_GUARD_CMD_ATTEST`)** | `0x0` (`HMAC=c54a5c38cb47b159...`) | PASS |
| **Tamper Detection (1-byte ciphertext flip)** | `0xffff3071` (`TEE_ERROR_MAC_INVALID`) | PASS (Rejected) |

> **Hardware Note:** The `827.98 ms` Secure World unwrap reflects software-emulated AES/SHA inside QEMU. On real ARMv8-A silicon with Crypto Extensions (AES/PMULL/SHA2), 2.59 MB AES-256-GCM + SHA-256 executes in single-digit milliseconds.

## Repository Layout

```text
trustinfer-edge-ai/
├── model_packer/       # Python: FP32->INT8 quantization, AES-256-GCM encryption, binary header export
├── ta_model_guard/     # C (OP-TEE TA): HUK Secure Storage, anti-rollback SVN, AEAD unwrap, attestation
├── host_runner/        # C++20: libteec client + zero-disk ONNX Runtime inference runner
└── docs/
    └── threat_model.md # Threat analysis, ISO/SAE 21434, EU AI Act, and ARM CCA production path
```

## Quick Start (Linux / WSL2)

1. **Quantize & Encrypt the Model:**
   ```bash
   python3 -m venv .venv && source .venv/bin/activate
   pip install torch torchvision --index-url https://download.pytorch.org/whl/cpu
   pip install onnx onnxruntime cryptography
   python3 model_packer/pack_model.py
   python3 model_packer/export_bin_header.py
   ```
2. **Build the OP-TEE Trusted Application (`ta_model_guard`):**
   ```bash
   cd ta_model_guard/ta
   make CROSS_COMPILE=$HOME/optee-qemu-v8/toolchains/aarch64/bin/aarch64-linux-gnu- \
        TA_DEV_KIT_DIR=$HOME/optee-qemu-v8/optee_os/out/arm/export-ta_arm64
   ```
3. **Run in QEMU ARM64:**
   Boot OP-TEE `qemu_v8` with `QEMU_VIRTFS_ENABLE=y QEMU_VIRTFS_HOST_DIR=$PWD`, copy `7c9e6679-7425-40de-944b-e07fc1f90ae7.ta` to `/lib/optee_armtz/`, and run:
   ```bash
   LD_LIBRARY_PATH=/mnt/host/third_party/ort/lib /mnt/host/host_runner/trustinfer_ort
   ```

See `docs/threat_model.md` for the full security analysis, regulatory alignment (ISO/SAE 21434, UNECE R155, EU AI Act), and production migration path to **ARM CCA**.
