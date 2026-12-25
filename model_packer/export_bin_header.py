import json, struct

manifest = json.load(open("artifacts/manifest.json"))
raw = open("artifacts/mobilenet_v3_int8.tmodel", "rb").read()
ct, tag = raw[:-16], raw[-16:]

hdr = struct.pack(
    "<II12s16s32sI",
    0x54494E46,  # "TINF"
    manifest["svn"],
    bytes.fromhex(manifest["iv_hex"]),
    tag,
    bytes.fromhex(manifest["plaintext_sha256"]),
    len(ct),
)

open("artifacts/header.bin", "wb").write(hdr)
open("artifacts/mobilenet_v3_int8.ct", "wb").write(ct)
print(f"Wrote header.bin ({len(hdr)} B) and mobilenet_v3_int8.ct ({len(ct)} B)")
