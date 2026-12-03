# TesseraCT changelog

## HEAD

* Migrate chain validation from `internal/lax509` to `filippo.io/sunlight/chain` by @phbnf in https://github.com/transparency-dev/tesseract/pull/1014
  * Breaking: deleted `internal/lax509`; `ChainValidator` and `CTStorage.AddIssuerChain` now take raw DER bytes / `*chain.Verified`.
  * Breaking: `--ext_key_usages` only accepts `""`, `ServerAuth`, or `BrandIndicatorForMessageIdentification` (`Any` kept as a deprecated alias).
  * Breaking: `--accept_sha1_signing_algorithms` is deprecated (SHA-1 is always accepted; explicitly setting `=false` fails startup).
  * Policy: rejects Precertificate Signing Certificates and non-RSA/ECDSA roots, public keys, and signatures.
* Replace `--roots_reject_fingerprints` / `--intermediates_reject_fingerprints` with `--blocked_spki` by @phbnf in https://github.com/transparency-dev/tesseract/pull/1017
  * Breaking: old CLI flags, `RejectRoots`/`RejectIntermediates`, and Terraform vars removed; migrate to `--blocked_spki` / `blocked_spkis` with SPKI SHA-256 hashes (not cert DER hashes).
* Remove `RejectExtensions` by @phbnf in https://github.com/transparency-dev/tesseract/pull/1016
  * Breaking: `ChainValidationConfig.RejectExtensions` removed (`--reject_extension` kept as a deprecated no-op).
* Validate chains before `NotBefore` rate limiting by @phbnf in https://github.com/transparency-dev/tesseract/pull/1015
  * Breaking: metric `tesseract.notbefore.age.unverified` renamed to `tesseract.notbefore.age`.
* Require Go 1.27 by @phbnf in https://github.com/transparency-dev/tesseract/pull/1011
* Migrate GCP OTel exporters to OTLP by @phbnf in https://github.com/transparency-dev/tesseract/pull/945
  * Caution: [this changes the name of exported metrics](https://github.com/GoogleCloudPlatform/opentelemetry-operations-go/blob/main/MIGRATION.md#migrate-from-google-cloud-monitoring-exporter-to-otlp-exporter)

