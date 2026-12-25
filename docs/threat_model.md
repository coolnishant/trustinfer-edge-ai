# TrustInfer Threat Model & Production Hardening Path

## 1. Protected Assets & Trust Boundaries

| Asset | Security Goal | Storage / Lifecycle |
| :--- | :--- | :--- |
| **Quantized Model Weights (`.tmodel`)** | Confidentiality (IP protection) & Integrity | Encrypted at rest (`AES-256-GCM`); decrypted only into ephemeral RAM |
| **Model Encryption Key (MEK)** | Confidentiality | Provisioned into OP-TEE `TEE_STORAGE_PRIVATE` (HUK-derived wrapping) |
| **Security Version Number (SVN)** | Integrity / Monotonicity | Stored in OP-TEE Secure Storage; blocks downgrade attacks |
| **Inference Provenance** | Authenticity & Freshness | Bound via HMAC-SHA256 quote over `(model_sha256 || svn || nonce)` |

**Trust Boundary:** Normal World (Linux kernel, rootfs, `host_runner`, ONNX Runtime) is untrusted for storage and key custody. Only Secure World (`OP-TEE OS` + `ta_model_guard`) holds the MEK and persistent SVN counter.

## 2. Threat Analysis & Mitigations

| Threat / Attack Vector | Impact | TrustInfer Mitigation | Verified Behavior |
| :--- | :--- | :--- | :--- |
| **Offline Flash Extraction** | Proprietary model IP stolen from storage | Weights encrypted (`AES-256-GCM`); zero plaintext written to disk | Plaintext never touches flash; RAM buffer wiped post-init |
| **Model Weight Tampering** | Silent misclassification or trojan injection | AES-GCM 128-bit auth tag + in-TA SHA-256 verification | 1-byte flip rejected with `0xffff3071` (`TEE_ERROR_MAC_INVALID`) |
| **Model Downgrade / Rollback** | Re-introducing patched vulnerabilities | TA enforces `hdr.svn >= stored_svn` against Secure Storage | Older SVN rejected with `0xffff000f` (`TEE_ERROR_SECURITY`) |
| **Unattested Model Execution** | Edge node spoofs approved model version | `CMD_ATTEST` binds `model_sha256`, `svn`, and caller `nonce` | Returns verifiable 32-byte MAC quote |
| **Compromised Linux Root (RAM Scraping)** | Root reads `Ort::Session` heap during inference | **Out-of-scope for TrustZone Mode 1**; window minimized via buffer wipe | Addressed via ARM CCA / Split Inference (Section 4) |

## 3. Regulatory & Standards Mapping

- **ISO/SAE 21434:** Supports TARA mitigation of unauthorized AI model extraction and modification on ADAS/IVI ECUs via hardware-rooted key storage, authenticated loading, and monotonic anti-rollback.
- **UNECE R155:** Protects OTA ML model updates against tampering and version downgrade across vehicle lifecycles.
- **EU AI Act (Article 15):** Technical controls protecting high-risk AI model integrity on edge hardware with auditable model provenance via attestation quotes.

## 4. Production Hardening Path

1. **ARM CCA (Confidential Compute Architecture):** Move `host_runner` + ONNX Runtime into a hardware-isolated ARM CCA Realm VM to close the compromised-Linux-root RAM gap while keeping native NEON/SVE performance.
2. **Split-Layer Confidential Inference:** On existing Armv8-A SoCs without CCA, execute the public backbone in Normal World and the proprietary final classification head inside `ta_model_guard`.
3. **Asymmetric DICE / HSM Attestation:** Upgrade HMAC-SHA256 quotes to ECDSA P-256 backed by a DICE/HSM leaf certificate chain and verify offline manifests against a fused OEM ROTPK.
4. **RPMB-Backed Anti-Rollback:** Enable `CFG_RPMB_FS=y` so eMMC/UFS hardware replay protection backs `stored_svn`.
