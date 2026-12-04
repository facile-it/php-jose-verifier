# Change Log
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/)
and this project adheres to [Semantic Versioning](http://semver.org/).

## [Unreleased] - yyyy-mm-dd

Here we write upgrading notes for brands. It's a team effort to make them as
straightforward as possible.

### Added
- Optional allowlist of accepted tenants when Azure AD issuer validation is
  enabled (`aadIssValidation`). Use `withAadAllowedTenants(array $tenantIds)`
  on the verifier builders to reject tokens whose `tid` claim does not belong
  to an allowed tenant before signature verification. When the list is not
  configured, the behaviour is unchanged and any tenant is accepted.
- Optional `typ` header validation to prevent token-type confusion
  (RFC 9068 §2.1, RFC 8725 §3.12). Use `withExpectedTyp('at+jwt')` on the
  verifier builders: both the short form and the media type form
  (`application/at+jwt`) are accepted, and the `typ` header becomes required
  when an expected type is configured. Disabled by default for compatibility
  with issuers that do not emit a conforming `typ`.

### Fixed
- `at_hash`, `c_hash` and `s_hash` claims are now verified with the correct
  hash algorithm for `EdDSA`/`Ed25519` signatures (SHA-512, as used internally
  by Ed25519 per RFC 8037); previously they were wrongly verified with
  SHA-256. Algorithms without a defined hash (`none` or unknown values) no
  longer fall back to SHA-256 and now fail with a clear error; `Ed448` fails
  explicitly since SHAKE256 is not supported by `hash()`.

### Changed
- Exception messages for failed checks no longer echo token-controlled values
  (`kid` header and claim values) and are now static. Claim details remain
  available through `InvalidTokenClaimException::getClaim()` and `getValue()`.
- When JWKS caching is enabled, consecutive `reload()` calls (e.g. triggered by
  an unknown `kid`) are now throttled by a 60 seconds cooldown to bound forced
  remote refetches; the cooldown can be changed or disabled with
  `JwksProviderBuilder::withReloadCooldown()`.


## [1.0.2] - 2026-12-04

### Security
- Harden the handling of the `none` algorithm. With `web-token/jwt-library`
  < 4.3.0, if no signing algorithm was configured for the client (e.g.
  `id_token_signed_response_alg`) and the JWKS of the provider contained a
  signing key without the `alg` parameter, an unsigned token could be accepted
  by the ID Token, UserInfo and JWT verifiers, including when carried by an
  encrypted token. Since `web-token/jwt-library` 4.3.0 the key type is checked
  and this does not occur. The minimum required version of
  `web-token/jwt-library` is now `^4.3`, and the fix does not depend on the
  installed version.

### Added
- Support for the fully-specified `Ed25519` and `Ed448` signature algorithms
  (RFC 9864). `Ed448` requires OpenSSL with PHP 8.4 or later. The `EdDSA`
  algorithm is still accepted to verify existing tokens.

### Changed
- Unsupported signature algorithms are now reported as `InvalidTokenException`
  instead of a `web-token` exception.
- The cache key used by `CachedJwksProvider` when built with
  `JwksProviderBuilder` has changed, so cached JWKS are fetched again once after
  the upgrade.

### Breaking changes
- The `none` algorithm is no longer part of the default set of accepted
  algorithms. It is accepted only when the expected algorithm is explicitly
  `none` (e.g. `id_token_signed_response_alg=none`), the signature is empty and
  no key is needed. As per OpenID Connect Core 3.1.3.7 this is meant for the
  code flow only.
- `IdTokenVerifierBuilder` now defaults the expected algorithm to `RS256` when
  `id_token_signed_response_alg` is not set, as defined by OpenID Connect Core.
  ID Tokens signed with a different algorithm now require the client to
  configure it explicitly.
- The minimum required version of `web-token/jwt-library` is now `^4.3`.

## [1.0.1] - 2026-12-02
 - Add missing license

## [1.0.0] - 2026-06-12
 - Drop support for PHP 8.1
 - [BC] Upgrade to `web-token/jwt-library` 4.x - since this contains breaking changes, refer to the [upgrade guide](https://web-token.spomky-labs.com/migration/from-v3.x-to-v4.0)
 - [Internal] Adopt Rector

## [0.5.2] - 2026-01-12
### Fixed
- Fix deprecation coming from `web-token/jwt-library`

## [0.5.1] - 2026-01-08

### Fixed
- Fixed jwt-library warning porting commits from v0.4.4
- Add support for php 8.5


## [0.5.0] - 2026-01-02

### Added
- Add support for PHP 8.2 and 8.3

### Changed
- Drop support for PHP < 8.1
- Changed [`psalm`](https://psalm.dev) types
- Moved builders in `Facile\JoseVerifier\Builder` namespace
- Immutable builders
- Replaced deprecated `web-token/*` packages with `web-token/jwt-library`
- Drop support for JWE compression (deprecated dependency)

### Fixed
- Fixed check for mandatory `auth_time` when `require_auth_time` is `true`

### Removed
- Removed [`psalm`](https://psalm.dev) plugin


## [0.5.0-beta1] - 2024-04-27

### Added
- Add support for PHP 8.2 and 8.3

### Changed
- Drop support for PHP < 8.1
- Changed [`psalm`](https://psalm.dev) types
- Moved builders in `Facile\JoseVerifier\Builder` namespace
- Immutable builders
- Replaced deprecated `web-token/*` packages with `web-token/jwt-library`
- Drop support for JWE compression (deprecated dependency)

### Fixed
- Fixed check for mandatory `auth_time` when `require_auth_time` is `true`

### Removed
- Removed [`psalm`](https://psalm.dev) plugin
