# RFC 9421 appendix B vectors

Copied from [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.txt) with the RFC 8792 line
wrapping undone. The keys are the RFC's published test keys (B.1.3 `test-key-ecc-p256`, B.1.4
`test-key-ed25519`), not secrets.

- `b26-ed25519.base`, `b26-ed25519.signature`: B.2.6, signing a request with ed25519.
  Ed25519 is deterministic, so a signature made through ikigai-sign must equal it byte for byte.
- `b24-ecdsa-p256.base`, `b24-ecdsa-p256.signature`: B.2.4, signing a response with
  ecdsa-p256-sha256. ECDSA is randomized in the RFC, so it is tested by verifying.
- `test-key-*.pem`, `test-key-*.pub.pem`: B.1.3 and B.1.4.
