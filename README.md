# PasskeySeeker

Offline WebAuthn/passkey auditor. Paste a registration attestation or login
assertion JSON and get plain verdicts on the checks a server must do —
challenge, origin, ceremony type, RP ID hash, user presence/verification,
sign count, credential algorithm. English or Roman Urdu (`--lang ur`).
No network, no telemetry, Python standard library only.

**AUTHORIZED USE ONLY** — audit only your own or authorized test accounts.
Never paste production passkey material from real users.

Inspired by the passkey-testing lane of
[RUB-NDS/passkeys.tools](https://github.com/RUB-NDS/passkeys.tools)
(17 stars, Apache-2.0, checked 2026-12-21). PasskeySeeker is an original
Python standard-library build; no upstream code was copied. It does not
emulate authenticators or intercept live WebAuthn calls — it decodes and
audits captured JSON offline.

## Features
- Decodes `clientDataJSON`, `authenticatorData`, and `attestationObject`
  (built-in minimal CBOR decoder, no dependencies)
- Attested credential data: AAGUID, credential ID, COSE public key
  (key type, algorithm ES256/RS256/EdDSA/…, curve, RSA modulus size)
- Checks: challenge presence/length, HTTPS origin, expected-origin match,
  ceremony type, `rpIdHash` vs SHA-256(expected RP ID), UP/UV flags,
  sign-count clone signal, attestation format, crossOrigin
- Text or `--json` output; exit codes 0 = pass/warn, 1 = fail, 2 = parse error
- Roman Urdu verdicts with `--lang ur`

## Quick start
Prerequisites: Python 3.10+.

1. Clone and enter the repo:
   `git clone https://github.com/CyberBoy50/PasskeySeeker.git && cd PasskeySeeker`
   Expected: you are inside the `PasskeySeeker` folder.
2. Run the included login example:
   `python3 passkeyseeker.py examples/assertion.json --rp-id example.com --origin https://example.com`
   Expected output starts:
   ```
   PasskeySeeker verdict: PASS  (webauthn.get, https://example.com)
   [PASS] Challenge present (32 bytes) — server must compare it with the one it issued.
   [PASS] Origin is HTTPS: https://example.com
   ```
3. Run the included registration example:
   `python3 passkeyseeker.py examples/registration.json --rp-id example.com`
   Expected: verdict `WARN` (attestation format `none`), algorithm
   `ES256 (ECDSA P-256 + SHA-256)`, AAGUID and credential ID printed.
4. See a failing case (wrong origin, short challenge):
   `python3 passkeyseeker.py examples/suspicious.json --origin https://example.com`
   Expected: verdict `FAIL`, exit code 1.
5. Roman Urdu verdicts:
   `python3 passkeyseeker.py examples/assertion.json --rp-id example.com --lang ur`
   Expected: same checks in Roman Urdu, e.g. `Challenge mojood hai (32 bytes)`.

## Your own test data
Save the JSON your test page/server received (base64url fields, standard
`PublicKeyCredential` shape or flat fields) and run:
`python3 passkeyseeker.py my-assertion.json --rp-id yoursite.com --origin https://yoursite.com`

Note: PasskeySeeker audits structure and binding checks. It does not verify
the assertion signature — that stays your server's job with the stored
public key.

## Tests
`python3 -m unittest discover -s tests -v` — expected: `OK` (7 tests)

## License
MIT
