#!/usr/bin/env python3
"""PasskeySeeker — offline WebAuthn/passkey auditor.

Decode a registration attestation or login assertion (JSON with base64url
fields) and get plain verdicts on the checks a server must do: challenge,
origin, type, RP ID hash, user presence/verification, sign count, algorithm.

AUTHORIZED USE ONLY — audit only your own or authorized test accounts.
Never paste production passkey material from real users.
Original Python standard-library build. No upstream code copied.
"""
import argparse
import base64
import hashlib
import json
import struct
import sys

ALGORITHMS = {-7: "ES256 (ECDSA P-256 + SHA-256)", -35: "ES384 (ECDSA P-384 + SHA-384)",
              -36: "ES512 (ECDSA P-521 + SHA-512)", -8: "EdDSA (Ed25519)",
              -257: "RS256 (RSASSA-PKCS1 v1.5 + SHA-256)", -37: "PS256 (RSA-PSS + SHA-256)",
              -47: "ES256K (ECDSA secp256k1 + SHA-256)"}
CURVES = {1: "P-256", 2: "P-384", 3: "P-521", 6: "Ed25519", 8: "secp256k1"}
KEY_TYPES = {1: "OKP", 2: "EC2", 3: "RSA"}


def b64url_decode(value):
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    s = str(value).strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


# --- minimal CBOR decoder (maps, arrays, ints, bytes, text, bool/null) ---
def cbor_decode(data, pos=0):
    if pos >= len(data):
        raise ValueError("unexpected end of CBOR data")
    initial = data[pos]; pos += 1
    major, info = initial >> 5, initial & 0x1F
    if info < 24:
        arg = info
    elif info == 24:
        arg = data[pos]; pos += 1
    elif info == 25:
        arg = struct.unpack(">H", data[pos:pos + 2])[0]; pos += 2
    elif info == 26:
        arg = struct.unpack(">I", data[pos:pos + 4])[0]; pos += 4
    elif info == 27:
        arg = struct.unpack(">Q", data[pos:pos + 8])[0]; pos += 8
    else:
        raise ValueError("unsupported CBOR additional info %d" % info)
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major == 2:
        return data[pos:pos + arg], pos + arg
    if major == 3:
        return data[pos:pos + arg].decode("utf-8", "replace"), pos + arg
    if major == 4:
        items = []
        for _ in range(arg):
            item, pos = cbor_decode(data, pos)
            items.append(item)
        return items, pos
    if major == 5:
        mapping = {}
        for _ in range(arg):
            key, pos = cbor_decode(data, pos)
            val, pos = cbor_decode(data, pos)
            mapping[key] = val
        return mapping, pos
    if major == 7:
        return {20: False, 21: True, 22: None}.get(info, arg), pos
    raise ValueError("unsupported CBOR major type %d" % major)


def parse_authenticator_data(data):
    if len(data) < 37:
        raise ValueError("authenticatorData too short (%d bytes, minimum 37)" % len(data))
    flags_byte = data[32]
    parsed = {
        "rp_id_hash": data[:32].hex(),
        "flags": {
            "user_present": bool(flags_byte & 0x01),
            "user_verified": bool(flags_byte & 0x04),
            "backup_eligible": bool(flags_byte & 0x08),
            "backed_up": bool(flags_byte & 0x10),
            "attested_credential_data": bool(flags_byte & 0x40),
            "extensions": bool(flags_byte & 0x80),
        },
        "sign_count": struct.unpack(">I", data[33:37])[0],
    }
    pos = 37
    if parsed["flags"]["attested_credential_data"]:
        if len(data) < pos + 18:
            raise ValueError("attested credential data truncated")
        aaguid = data[pos:pos + 16]; pos += 16
        cred_len = struct.unpack(">H", data[pos:pos + 2])[0]; pos += 2
        cred_id = data[pos:pos + cred_len]; pos += cred_len
        cose_key, pos = cbor_decode(data, pos)
        parsed["attested"] = {
            "aaguid": "-".join([aaguid.hex()[0:8], aaguid.hex()[8:12], aaguid.hex()[12:16],
                                aaguid.hex()[16:20], aaguid.hex()[20:32]]),
            "credential_id": cred_id.hex(),
            "credential_id_length": cred_len,
            "cose_key": describe_cose_key(cose_key),
        }
    if parsed["flags"]["extensions"] and pos < len(data):
        try:
            ext, _ = cbor_decode(data, pos)
            parsed["extensions"] = {str(k): str(v) for k, v in ext.items()} if isinstance(ext, dict) else str(ext)
        except Exception as exc:  # noqa: BLE001
            parsed["extensions"] = "unparsed (%s)" % exc
    return parsed


def describe_cose_key(cose):
    if not isinstance(cose, dict):
        return {"raw": str(cose)}
    info = {"key_type": KEY_TYPES.get(cose.get(1), cose.get(1)),
            "algorithm": ALGORITHMS.get(cose.get(3), cose.get(3)),
            "algorithm_id": cose.get(3)}
    if cose.get(-1) is not None and cose.get(1) in (1, 2):
        info["curve"] = CURVES.get(cose.get(-1), cose.get(-1))
    for label, key in (("x_length", -2), ("y_length", -3)):
        if isinstance(cose.get(key), (bytes, bytearray)):
            info[label] = len(cose[key])
    if cose.get(1) == 3 and isinstance(cose.get(-1), (bytes, bytearray)):
        info["rsa_modulus_bits"] = len(cose[-1]) * 8
    return info


def extract_fields(payload):
    """Accept PublicKeyCredential JSON or a flat dict of base64url fields."""
    response = payload.get("response", payload)
    fields = {}
    for name in ("clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"):
        if response.get(name):
            fields[name] = b64url_decode(response[name])
    if payload.get("id"):
        fields["credential_id_b64"] = payload["id"]
    return fields


MSG = {
    "challenge_ok": ("Challenge present (%d bytes) — server must compare it with the one it issued.",
                     "Challenge mojood hai (%d bytes) — server ko apne diye hue challenge se match karna chahiye."),
    "challenge_short": ("Challenge is short (%d bytes) — at least 16 random bytes recommended.",
                        "Challenge chhota hai (%d bytes) — kam az kam 16 random bytes hone chahiye."),
    "challenge_missing": ("No challenge in clientDataJSON — replay protection is missing.",
                          "clientDataJSON mein challenge nahi — replay protection missing hai."),
    "origin_https": ("Origin is HTTPS: %s", "Origin HTTPS hai: %s"),
    "origin_http": ("Origin is not HTTPS: %s — passkeys require a secure context (localhost excepted).",
                    "Origin HTTPS nahi: %s — passkey ke liye secure context lazmi hai (localhost exception hai)."),
    "origin_match": ("Origin matches expected origin.", "Origin expected origin se match karta hai."),
    "origin_mismatch": ("Origin %s does NOT match expected %s — possible phishing relay.",
                        "Origin %s expected %s se match NAHI karta — phishing relay ho sakta hai."),
    "type_ok": ("Ceremony type: %s", "Ceremony type: %s"),
    "type_bad": ("Unexpected ceremony type: %s", "Ghair-mutawaqqa ceremony type: %s"),
    "rp_match": ("rpIdHash matches SHA-256 of RP ID '%s'.", "rpIdHash RP ID '%s' ke SHA-256 se match karta hai."),
    "rp_mismatch": ("rpIdHash does NOT match RP ID '%s' — credential was made for another site.",
                    "rpIdHash RP ID '%s' se match NAHI karta — credential kisi aur site ke liye bana tha."),
    "up_ok": ("User presence (UP) flag set — a person touched/confirmed the authenticator.",
              "User presence (UP) flag set hai — kisi ne authenticator confirm kiya."),
    "up_missing": ("User presence (UP) flag NOT set — server should reject.",
                   "User presence (UP) flag set NAHI — server ko reject karna chahiye."),
    "uv_ok": ("User verification (UV) flag set — PIN/biometric was checked.",
              "User verification (UV) flag set hai — PIN/biometric check hua."),
    "uv_missing": ("User verification (UV) flag not set — presence only, no PIN/biometric proof.",
                   "User verification (UV) flag set nahi — sirf presence hai, PIN/biometric ka saboot nahi."),
    "signcount": ("Sign count: %d (server should store it and reject a lower/equal repeat — clone signal).",
                  "Sign count: %d (server isay save kare aur kam/barabar repeat reject kare — clone ka signal hai)."),
    "signcount_zero": ("Sign count is 0 — authenticator does not support counters; clone detection unavailable.",
                       "Sign count 0 hai — authenticator counter support nahi karta; clone detection mumkin nahi."),
    "alg": ("Credential algorithm: %s", "Credential algorithm: %s"),
    "fmt": ("Attestation format: %s", "Attestation format: %s"),
    "fmt_none": ("Attestation format 'none' — no authenticator model proof; fine for most sites, weak for high assurance.",
                 "Attestation format 'none' — authenticator model ka saboot nahi; aam sites ke liye theek, high assurance ke liye kamzor."),
    "cross_origin": ("crossOrigin is true — ceremony ran in a cross-origin iframe; check your policy.",
                     "crossOrigin true hai — ceremony cross-origin iframe mein chali; apni policy check karein."),
}


def audit(payload, expected_rp_id=None, expected_origin=None, lang="en"):
    idx = 1 if lang == "ur" else 0
    checks = []

    def add(status, key, *args):
        checks.append({"status": status, "message": MSG[key][idx] % args if args else MSG[key][idx]})

    fields = extract_fields(payload)
    if "clientDataJSON" not in fields:
        raise ValueError("clientDataJSON field not found in input JSON")
    client_data = json.loads(fields["clientDataJSON"].decode("utf-8"))

    auth_data_bytes = fields.get("authenticatorData")
    attestation_format = None
    if "attestationObject" in fields:
        att_obj, _ = cbor_decode(fields["attestationObject"])
        attestation_format = att_obj.get("fmt")
        auth_data_bytes = att_obj.get("authData")
    if not auth_data_bytes:
        raise ValueError("authenticatorData / attestationObject.authData not found")
    auth = parse_authenticator_data(auth_data_bytes)

    # challenge
    challenge = client_data.get("challenge")
    if not challenge:
        add("fail", "challenge_missing")
    else:
        try:
            challenge_len = len(b64url_decode(challenge))
        except Exception:  # noqa: BLE001
            challenge_len = len(str(challenge))
        add("pass" if challenge_len >= 16 else "warn",
            "challenge_ok" if challenge_len >= 16 else "challenge_short", challenge_len)

    # origin
    origin = client_data.get("origin", "")
    if origin.startswith("https://") or origin.startswith("http://localhost") or origin.startswith("http://127."):
        add("pass", "origin_https", origin)
    else:
        add("fail", "origin_http", origin or "(missing)")
    if expected_origin:
        if origin.rstrip("/") == expected_origin.rstrip("/"):
            add("pass", "origin_match")
        else:
            add("fail", "origin_mismatch", origin, expected_origin)
    if client_data.get("crossOrigin"):
        add("warn", "cross_origin")

    # type
    ceremony = client_data.get("type", "")
    add("pass" if ceremony in ("webauthn.create", "webauthn.get") else "fail",
        "type_ok" if ceremony in ("webauthn.create", "webauthn.get") else "type_bad", ceremony or "(missing)")

    # rp id hash
    if expected_rp_id:
        expected_hash = hashlib.sha256(expected_rp_id.encode()).hexdigest()
        add("pass" if auth["rp_id_hash"] == expected_hash else "fail",
            "rp_match" if auth["rp_id_hash"] == expected_hash else "rp_mismatch", expected_rp_id)

    # flags
    add("pass" if auth["flags"]["user_present"] else "fail",
        "up_ok" if auth["flags"]["user_present"] else "up_missing")
    add("pass" if auth["flags"]["user_verified"] else "warn",
        "uv_ok" if auth["flags"]["user_verified"] else "uv_missing")

    # sign count
    if auth["sign_count"] == 0:
        add("info", "signcount_zero")
    else:
        add("info", "signcount", auth["sign_count"])

    if attestation_format:
        if attestation_format == "none":
            add("warn", "fmt_none")
        else:
            add("info", "fmt", attestation_format)
    cose = auth.get("attested", {}).get("cose_key")
    if cose and cose.get("algorithm"):
        add("info", "alg", cose["algorithm"])

    fails = sum(1 for c in checks if c["status"] == "fail")
    warns = sum(1 for c in checks if c["status"] == "warn")
    verdict = "FAIL" if fails else ("WARN" if warns else "PASS")
    return {"verdict": verdict, "ceremony": ceremony, "origin": origin,
            "client_data": client_data, "authenticator_data": auth,
            "attestation_format": attestation_format, "checks": checks}


def main(argv=None):
    parser = argparse.ArgumentParser(description="PasskeySeeker — offline WebAuthn/passkey auditor. AUTHORIZED USE ONLY.")
    parser.add_argument("file", help="JSON file with attestation/assertion (base64url fields), or - for stdin")
    parser.add_argument("--rp-id", help="expected RP ID, e.g. example.com")
    parser.add_argument("--origin", help="expected origin, e.g. https://example.com")
    parser.add_argument("--lang", choices=["en", "ur"], default="en", help="verdict language (ur = Roman Urdu)")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args(argv)

    try:
        raw = sys.stdin.read() if args.file == "-" else open(args.file, encoding="utf-8").read()
        result = audit(json.loads(raw), args.rp_id, args.origin, args.lang)
    except Exception as exc:  # noqa: BLE001
        print("ERROR: %s" % exc, file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        print("PasskeySeeker verdict: %s  (%s, %s)" % (result["verdict"], result["ceremony"], result["origin"]))
        icons = {"pass": "[PASS]", "warn": "[WARN]", "fail": "[FAIL]", "info": "[INFO]"}
        for check in result["checks"]:
            print("%s %s" % (icons[check["status"]], check["message"]))
        auth = result["authenticator_data"]
        print("signCount=%d  rpIdHash=%s..." % (auth["sign_count"], auth["rp_id_hash"][:16]))
        if auth.get("attested"):
            att = auth["attested"]
            print("AAGUID=%s  credentialId=%s... (%d bytes)  key=%s" %
                  (att["aaguid"], att["credential_id"][:16], att["credential_id_length"],
                   att["cose_key"].get("algorithm")))
    return 1 if result["verdict"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
