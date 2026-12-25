import hashlib, json, os, time
import numpy as np
import torch
from torchvision.models import mobilenet_v3_small, MobileNet_V3_Small_Weights
import onnxruntime as ort
from onnxruntime.quantization import quantize_dynamic, QuantType
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization

OUT_DIR = "artifacts"
os.makedirs(OUT_DIR, exist_ok=True)

fp32_path = f"{OUT_DIR}/mobilenet_v3_fp32.onnx"
int8_path = f"{OUT_DIR}/mobilenet_v3_int8.onnx"
enc_path  = f"{OUT_DIR}/mobilenet_v3_int8.tmodel"

# 1. Export pretrained MobileNetV3-Small to ONNX
print("[1/4] Exporting MobileNetV3-Small (FP32)...")
model = mobilenet_v3_small(weights=MobileNet_V3_Small_Weights.DEFAULT).eval()
dummy = torch.randn(1, 3, 224, 224)
torch.onnx.export(
    model, dummy, fp32_path,
    opset_version=17, input_names=["input"], output_names=["output"],
    dynamo=False,
)

# 2. Quantize FP32 -> INT8
print("[2/4] Quantizing to INT8...")
quantize_dynamic(fp32_path, int8_path, weight_type=QuantType.QUInt8)

# 3. Benchmark FP32 vs INT8 on CPU
def bench(path, runs=30):
    sess = ort.InferenceSession(path, providers=["CPUExecutionProvider"])
    x = np.random.randn(1, 3, 224, 224).astype(np.float32)
    for _ in range(5):  # warmup
        sess.run(None, {"input": x})
    t0 = time.perf_counter()
    for _ in range(runs):
        sess.run(None, {"input": x})
    ms = (time.perf_counter() - t0) * 1000 / runs
    mb = os.path.getsize(path) / (1024 * 1024)
    return mb, ms

fp32_mb, fp32_ms = bench(fp32_path)
int8_mb, int8_ms = bench(int8_path)
print(f"[3/4] FP32: {fp32_mb:.2f} MB | {fp32_ms:.2f} ms/inf")
print(f"      INT8: {int8_mb:.2f} MB | {int8_ms:.2f} ms/inf")

# 4. Encrypt INT8 model (AES-256-GCM) & sign manifest (ECDSA P-256)
print("[4/4] Encrypting model & signing manifest...")
plaintext = open(int8_path, "rb").read()
mek = AESGCM.generate_key(bit_length=256)
iv = os.urandom(12)
ciphertext = AESGCM(mek).encrypt(iv, plaintext, None)
open(enc_path, "wb").write(ciphertext)

priv_key = ec.generate_private_key(ec.SECP256R1())
manifest = {
    "model_name": "mobilenet_v3_small_int8",
    "svn": 1,
    "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
    "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
    "iv_hex": iv.hex(),
    "size_bytes": len(plaintext),
}
manifest_bytes = json.dumps(manifest, sort_keys=True).encode()
signature = priv_key.sign(manifest_bytes, ec.ECDSA(hashes.SHA256()))

open(f"{OUT_DIR}/manifest.json", "wb").write(manifest_bytes)
open(f"{OUT_DIR}/manifest.sig", "wb").write(signature)
open(f"{OUT_DIR}/dev_mek.bin", "wb").write(mek)  # Will be wrapped by OP-TEE HUK next
open(f"{OUT_DIR}/verify_pub.pem", "wb").write(
    priv_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
)
print("Done! Artifacts written to ./artifacts/")
