# Changelog

## v0.3.1 (2026-12-25)

### Documentation

- The README shows Hex.pm and HexDocs badges next to CI and license.

## v0.3.0 (2026-12-24)

### Fixed

- Request URLs that strict RFC 3986 parsing rejects, such as `?ids[]=1`,
  `?q=a|b`, and `?q={x}`, can now be signed and verified.
  `MessageSignatures.Message.from_request/1` raised `:invalid_message` for
  them, so `MessageSignatures.Plug` raised on every such request and the
  Req step raised before sending.
- `@target-uri` now follows RFC 9110: an empty path is `/` and the fragment
  is left out. A request signed for `https://example.com` produced a
  signature its recipient, which sees `https://example.com/`, could not
  verify.
- `verify/2` validates only the selected signature (RFC 9421 Section 3.2).
  Another signature on the message that uses `tr`, an unknown component or
  parameter, or a label present in only one of the two fields no longer
  fails verification of the selected one. `parse_signatures/1` still
  validates every signature.
- `MessageSignatures.Plug` answers a request without a host with 400
  instead of raising.
- `sign/2` and `signature_base/3` return `:malformed_signature_input` for
  an unknown key in `:params`. They dropped it silently, so a misspelt
  `expires` produced a signature without an expiry.

### Added

- Sign and verify with `ml-dsa-65` and `ml-dsa-87`
  ([C2SP httpsig-pq](https://c2sp.org/httpsig-pq@v1.0.1), registered in the
  IANA HTTP Signature Algorithms registry) under the same runtime
  requirement as `ml-dsa-44`: Erlang/OTP 28.1+ with OpenSSL 3.5+.
  `MessageSignatures.Key.from_pem/2` loads their seed-only PKCS#8 and SPKI
  keys.
- RFC 9651 Structured Fields, which obsoletes RFC 8941: Date (`@1659578233`)
  and Display String (`%"f%c3%bc"`) values are parsed and serialized. The
  `sf` and `key` component parameters work on fields that carry them, and a
  `Signature-Input` parameter of either type no longer fails verification.
- The `sf` parameter knows the 33 permanent fields that have a Structured
  Type in the IANA HTTP Field Name Registry as of 2026-12-17, up from 12.
  Among the additions are `unencoded-digest`, `cdn-cache-control`, and
  `deprecation`. `:sf_types` still overrides and extends the table.
- `MessageSignatures.Message.from_request/1` accepts a `URI` struct as
  `:url`.

### Compatibility

- The default `algorithms: :all` policy now includes ML-DSA-65 and
  ML-DSA-87. Explicit algorithm lists are unchanged.
- A signature over `@target-uri` for a URL with an empty path or with a
  fragment has a different signature base than in 0.2.0. Signatures over
  other URLs are unchanged.
- With a selected label missing from `Signature`, `verify/2` returns
  `:malformed_signature` for that label; other labels no longer matter.

## v0.2.0 (2026-12-19)

### Added

- Sign and verify HTTP messages with `ml-dsa-44` on Erlang/OTP 28.1+ with
  OpenSSL 3.5+. Load seed-only PKCS#8 private keys and SPKI public keys
  with `MessageSignatures.Key.from_pem/2`.
- Signing and verification return `:algorithm_unavailable` for ML-DSA-44
  on unsupported runtimes. Existing algorithms retain their runtime support.

### Compatibility

- The default `algorithms: :all` policy now includes ML-DSA-44. Explicit
  algorithm lists are unchanged.
- Fix ECDSA signature decoding syntax for Elixir 1.20.

Thanks to [@MSch](https://github.com/MSch) for [PR #1](https://github.com/ivan-podgurskiy/message_signatures/pull/1).

## v0.1.0 (2026-07-22)

### Added

- RFC 9421 HTTP Message Signatures for request and response message
  components, including strict signature-base canonicalization, signing,
  verification, key-resolution, nonce-checking, and optional Req and Plug
  integrations.
- Support for `hmac-sha256`, `ed25519`, `ecdsa-p256-sha256`,
  `ecdsa-p384-sha384`, `rsa-pss-sha512`, and `rsa-v1_5-sha256`.
- All RFC 9421 Appendix B vectors asserted byte-exact on signature-base
  construction; B.2.5/B.2.6 byte-exact on signing.
- A Python differential check against pyauth/http-message-signatures 0.5.0
  produced 50/50 HMAC-SHA256 agreement across varied methods,
  component subsets, paths, and queries.
