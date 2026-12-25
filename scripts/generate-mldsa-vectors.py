#!/usr/bin/env python3 -I
"""Writes Tests/PostQuantumTests/Vectors/mldsa_openssl.json from the OpenSSL command line (4.1 or later).

An oracle independent of the Swift code under test, for the parts the published vectors leave
out: exact signatures. For ML-DSA-65 and ML-DSA-87, keys from fixed 32-byte seeds sign messages
of several lengths under several contexts, both deterministically (rnd = 0^32, FIPS 204
Algorithm 2 with the deterministic variant) and hedged with a fixed rnd (OpenSSL's
`test-entropy`), so the expected signature is a function of the inputs alone.

Run from the repository root:
    python3 -I scripts/generate-mldsa-vectors.py /opt/homebrew/bin/openssl
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile

OPENSSL = sys.argv[1] if len(sys.argv) > 1 else "openssl"
PUBLIC_KEY_BYTES = {"ML-DSA-65": 1952, "ML-DSA-87": 2592}


def run(*arguments):
    subprocess.run([OPENSSL, *arguments], check=True, capture_output=True)


def derived(label, length):
    """Fixed bytes: SHAKE256 of a label, so every input is reproducible and documented."""
    return hashlib.shake_256(label.encode()).digest(length)


def main():
    version = subprocess.run([OPENSSL, "version"], check=True, capture_output=True, text=True).stdout.strip()
    cases = []
    with tempfile.TemporaryDirectory() as work:
        key, public, message_file, signature = (os.path.join(work, n) for n in ("k.pem", "pub.der", "msg", "sig"))
        for algorithm, public_bytes in PUBLIC_KEY_BYTES.items():
            for key_index in range(4):
                seed = derived(f"{algorithm} seed {key_index}", 32)
                run("genpkey", "-algorithm", algorithm, "-pkeyopt", f"hexseed:{seed.hex()}", "-out", key)
                run("pkey", "-in", key, "-pubout", "-outform", "DER", "-out", public)
                with open(public, "rb") as f:
                    public_key = f.read()[-public_bytes:]
                for message_length in (0, 1, 64, 1000):
                    message = derived(f"{algorithm} message {key_index} {message_length}", message_length)
                    with open(message_file, "wb") as f:
                        f.write(message)
                    for context in (b"", b"\x01\x02", derived("context", 255)):
                        for rnd in (None, derived(f"{algorithm} rnd {key_index} {message_length} {len(context)}", 32)):
                            arguments = ["pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", message_file, "-out", signature]
                            if context:
                                arguments += ["-pkeyopt", f"hexcontext-string:{context.hex()}"]
                            if rnd is None:
                                arguments += ["-pkeyopt", "deterministic:1"]
                            else:
                                arguments += ["-pkeyopt", f"hextest-entropy:{rnd.hex()}"]
                            run(*arguments)
                            with open(signature, "rb") as f:
                                signature_bytes = f.read()
                            cases.append({
                                "parameterSet": algorithm,
                                "seed": seed.hex(),
                                "publicKey": public_key.hex(),
                                "message": message.hex(),
                                "context": context.hex(),
                                "rnd": None if rnd is None else rnd.hex(),
                                "signature": signature_bytes.hex(),
                            })
    with open("Tests/PostQuantumTests/Vectors/mldsa_openssl.json", "w") as f:
        json.dump({"source": version, "cases": cases}, f, indent=0)
    print(len(cases), "cases from", version)


main()
