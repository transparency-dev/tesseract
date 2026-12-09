# TesseraCT changelog

## HEAD

## v0.3.0

### OPERATOR ACTION REQUIRED

> [!WARNING]
> Upgrading from `v0.2.0` (or `v0.1.2`) **requires** updating removed/renamed CLI flags, Terraform variables, and GCP monitoring dashboards/alerts — otherwise, the TesseraCT binary may exit on startup with an error until the argument list is corrected. Review every item below before rolling out `v0.3.0`.

#### CLI flags & Terraform

* **Removed `--accept_sha1_signing_algorithms` and `--reject_extension`** ([#1014](https://github.com/transparency-dev/tesseract/pull/1014), [#1016](https://github.com/transparency-dev/tesseract/pull/1016)):
  * SHA-1 signatures are now always accepted, no flag needed anymore. This flag was an artifact of `internal/lax509`, which has now been replaced with [`sunlight/chain`](https://github.com/FiloSottile/sunlight/tree/main/chain).
  * **GCP GCE Terraform users:** update your module ref before upgrading the binary — older `deployment/modules/gcp/gce/tesseract/main.tf` passed `-accept_sha1_signing_algorithms=true`, which will prevent `v0.3.0` from starting.
  * **OPERATORS: stop using these flags. Open an issue if you relied on them.**
* **Restricted `--ext_key_usages` values** ([#1014](https://github.com/transparency-dev/tesseract/pull/1014)):
  * Only `""` (default, allow all), `ServerAuth`, or `BrandIndicatorForMessageIdentification` are accepted. `Any`, comma-separated lists, and other `x509.ExtKeyUsage` names are no longer accepted.
  * **OPERATORS: If you used to set `--ext_key_usages="Any"`, replace with `--ext_key_usages=""`. If you relied on the default value previously, no change is required. If you used to set `--ext_key_usages="ServerAuth"`, no change is required.**
* **Replaced `--roots_reject_fingerprints` / `--intermediates_reject_fingerprints` with `--blocked_spki`** ([#1017](https://github.com/transparency-dev/tesseract/pull/1017)):
  * Old CLI flags and Terraform variable `roots_reject_fingerprints` are removed. Migrate to `--blocked_spki` / Terraform `blocked_spkis` using **SPKI SHA-256 hashes** (not certificate DER hashes).
  * **OPERATORS: replace `--roots_reject_fingerprints` and `--intermediates_reject_fingerprints` with `--blocked_spki`. If the previous flags specified SPKIs, you just need to copy paste the values. If they listed DER fingerprints, [you need to convert them to hex-encoded SHA-256 SPKIs](https://github.com/transparency-dev/tesseract/blob/main/cmd/tesseract/README.md#other-filtering).**

#### Observability & metrics

* **GCP OTel exporters migrated to OTLP** (`telemetry.googleapis.com:443`) ([#945](https://github.com/transparency-dev/tesseract/pull/945)):
  * [Changes exported metric names](https://github.com/GoogleCloudPlatform/opentelemetry-operations-go/blob/main/MIGRATION.md#migrate-from-google-cloud-monitoring-exporter-to-otlp-exporter) (`workload.googleapis.com/...` → `prometheus.googleapis.com/...`). Update GCP dashboards and alerts accordingly.
  * **OPERATORS: If you use GCP, update your dashboards accordingly.**
* **Metric renamed:** `tesseract.notbefore.age.unverified` → `tesseract.notbefore.age` (recorded after chain validation, with the `tesseract.origin` attribute) ([#1015](https://github.com/transparency-dev/tesseract/pull/1015)).
  * **OPERATORS: update your dashboards accordingly.**
* **Metric unit changed:** `tesseract.http.request.duration` unit fixed from `ms` to `s` (matching the seconds actually recorded) ([#932](https://github.com/transparency-dev/tesseract/pull/932)).
  * **OPERATORS: impact on dashboards may vary depending on how and when they were set up. Monitor the rollout, and edit your dashboards accordingly.**

### Notable changes

#### Chain validation

* **Migrated chain validation from `internal/lax509` to `filippo.io/sunlight/chain`** ([#1014](https://github.com/transparency-dev/tesseract/pull/1014)). This will result in more chains being accepted, and remains safe. See [this thread](https://groups.google.com/a/chromium.org/g/ct-policy/c/sS-QeWvCPPE) and [analysis](https://github.com/phbnf/unlax509). As additional intentional side effects:
  * **Policy:** rejects Precertificate Signing Certificates (https://github.com/transparency-dev/tesseract/issues/995) and non-RSA/ECDSA roots, public keys, and signatures (https://github.com/transparency-dev/tesseract/issues/1018).
  * **Go API:** deleted `internal/lax509`; `ChainValidator` and `CTStorage.AddIssuerChain` now take raw DER bytes / `*chain.Verified`.
* **Go `ChainValidationConfig` changes:** replaced `RejectRoots` / `RejectIntermediates` with `BlockedSPKIs` ([#1017](https://github.com/transparency-dev/tesseract/pull/1017)) and removed `RejectExtensions` ([#1016](https://github.com/transparency-dev/tesseract/pull/1016)).
* **eMudhra incident:** See https://emudhra.we-have-a-problem.com/ for full context. TesseraCT now rejects the eMudhra intermediates by default (https://github.com/transparency-dev/tesseract/pull/965, https://github.com/transparency-dev/tesseract/pull/966) *(also included in v0.2.0)*.

#### Other notable changes

* **Debug HTTP endpoints removed:** `/debug/pprof` and `/debug/vars` are no longer exposed ([#997](https://github.com/transparency-dev/tesseract/pull/997)).
* **Go 1.27 is now required** ([#1011](https://github.com/transparency-dev/tesseract/pull/1011)).
* **Graceful shutdown:** added `--shutdown_timeout` (default `8s`) to drain in-flight HTTP requests and the Tessera appender on `SIGINT`/`SIGTERM`; set below your platform's `SIGKILL` grace period ([#991](https://github.com/transparency-dev/tesseract/pull/991)).
* **Oversized entries & pushback:** returns HTTP `413 Request Entity Too Large` when Tessera returns `tessera.ErrEntryTooLarge`, and handles pushback errors returned by `future()` ([#1019](https://github.com/transparency-dev/tesseract/pull/1019)).
* **Default dropped OTel metric (GCP):** added `--drop_metrics` flag, defaulting to `rpc.client.call.duration` to avoid high-cardinality gRPC client histograms ([#917](https://github.com/transparency-dev/tesseract/pull/917), [#923](https://github.com/transparency-dev/tesseract/pull/923)).
* **Cloud Run support:** OTel `instanceID` detection works on Cloud Run ([#986](https://github.com/transparency-dev/tesseract/pull/986)), and the external load balancer Terraform module supports Cloud Run Serverless NEG backends ([#1007](https://github.com/transparency-dev/tesseract/pull/1007)).

### New Contributors and Thanks!

* @robstradling made their first contribution in https://github.com/transparency-dev/tesseract/pull/932

### What's Changed

> Note: `v0.2.0` was branched from `v0.1.2` with [#965](https://github.com/transparency-dev/tesseract/pull/965) and [#966](https://github.com/transparency-dev/tesseract/pull/966) cherry-picked. Everything else below since `v0.1.2` is newly released in `v0.3.0` (and `#965` is superseded by `#1017`).

#### Chain validation & policy

* Migrate chain validation from internal/lax509 to filippo.io/sunlight/chain by @phbnf in https://github.com/transparency-dev/tesseract/pull/1014
* Replace RejectRoots and RejectIntermediates with SPKI-only BlockedSPKIs by @phbnf in https://github.com/transparency-dev/tesseract/pull/1017
* Remove RejectExtensions by @phbnf in https://github.com/transparency-dev/tesseract/pull/1016
* Validate chains before NotBefore rate limiting and rename metric by @phbnf in https://github.com/transparency-dev/tesseract/pull/1015
* testdata: put the CT EKU in the Extended Key Usage extension by @phbnf in https://github.com/transparency-dev/tesseract/pull/999
* Block submission per intermediate by @phbnf in https://github.com/transparency-dev/tesseract/pull/965 *(in v0.2.0; superseded by #1017)*
* Default list of intermediates to block by @phbnf in https://github.com/transparency-dev/tesseract/pull/966 *(in v0.2.0)*
* Fix flag ext_key_usages description and have better default value by @phbnf in https://github.com/transparency-dev/tesseract/pull/911 *(superseded by #1014)*
* s/ext_key_usage/ext_key_usages by @phbnf in https://github.com/transparency-dev/tesseract/pull/910

#### Reliability, performance & security

* Bump Tessera & track changes by @AlCutter in https://github.com/transparency-dev/tesseract/pull/1019
* Remove pprof and debug var exports by @AlCutter in https://github.com/transparency-dev/tesseract/pull/997
* Drain the log and stop background tasks on shutdown by @patflynn in https://github.com/transparency-dev/tesseract/pull/991
* Disable MPTCP on tesseract binaries by @AlCutter in https://github.com/transparency-dev/tesseract/pull/979
* Migrate away from deprecated http2.Transport by @phbnf in https://github.com/transparency-dev/tesseract/pull/946
* Bugfix hunt by @robstradling in https://github.com/transparency-dev/tesseract/pull/932

#### Observability (OTel & metrics)

* Make OTel instanceID work with Cloud Run too by @AlCutter in https://github.com/transparency-dev/tesseract/pull/986
* Migrate GCP OTel exporters to OTLP by @phbnf in https://github.com/transparency-dev/tesseract/pull/945
* --drop_metrics=rpc.client.call.duration by @phbnf in https://github.com/transparency-dev/tesseract/pull/923
* Upgrade otelgrpc to v0.70.0 and add --drop_metrics flag by @phbnf in https://github.com/transparency-dev/tesseract/pull/917

#### GCP deployment & Terraform

* gcp/loadbalancer/external: support Cloud Run Serverless NEG backends by @patflynn in https://github.com/transparency-dev/tesseract/pull/1007
* Add subnetwork to GCP deployment by @AlCutter in https://github.com/transparency-dev/tesseract/pull/1001
* gcp/tesseract: add enable_public_ip option to GCE module by @AlCutter in https://github.com/transparency-dev/tesseract/pull/998
* Make number of VMs customizable by @phbnf in https://github.com/transparency-dev/tesseract/pull/970
* Add 2028 test logs and root information by @phbnf in https://github.com/transparency-dev/tesseract/pull/984
* Remove unused staging Cloud Build and preloader modules by @phbnf in https://github.com/transparency-dev/tesseract/pull/982
* Remove Arche staging log configs and docs by @phbnf in https://github.com/transparency-dev/tesseract/pull/977
* Deployment/gcp: use hyperdisk-balanced boot disk for C4 and N4 VMs by @phbnf in https://github.com/transparency-dev/tesseract/pull/968
* Allow customizing distribution policy zones by @phbnf in https://github.com/transparency-dev/tesseract/pull/967
* gcp/tesseract: support configurable MIG distribution policy target shape by @mhutchinson in https://github.com/transparency-dev/tesseract/pull/957

#### Docs & other

* Introduce CHANGELOG.md by @phbnf in https://github.com/transparency-dev/tesseract/pull/948
* docs: add tesseract-announce mailing list to README by @patflynn in https://github.com/transparency-dev/tesseract/pull/996
* Update root certificate stores for staging logs by @roger2hk in https://github.com/transparency-dev/tesseract/pull/936
* Sectigo public instances by @robstradling in https://github.com/transparency-dev/tesseract/pull/935
* docs: remove Go Report Card badge from README.md by @roger2hk in https://github.com/transparency-dev/tesseract/pull/934
* Update public test instances in README by @roger2hk in https://github.com/transparency-dev/tesseract/pull/933
* Ignore Tessera updates <= 1.0.4 by @phbnf in https://github.com/transparency-dev/tesseract/pull/921
* Pin checkout at hash, and fix ko-setup tag by @phbnf in https://github.com/transparency-dev/tesseract/pull/913
* Hammer POSIX instructions by @phbnf in https://github.com/transparency-dev/tesseract/pull/902
* Update beta roadmap by @phbnf in https://github.com/transparency-dev/tesseract/pull/839

#### Bumps

* Bump the all-deps group with 21 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/1023
* Bump aws-actions/configure-aws-credentials from 6.3.1 to 6.3.2 in the all-deps group by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/1022
* Bump the all-deps group across 2 directories with 1 update by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/1021
* Bump merkle by @AlCutter in https://github.com/transparency-dev/tesseract/pull/1013
* Update Go to 1.27 by @phbnf in https://github.com/transparency-dev/tesseract/pull/1011
* Bump tessera@7b61b8aa16d229774373273c85e4d868d9d2c2be by @AlCutter in https://github.com/transparency-dev/tesseract/pull/987
* Bump go toolchain to 1.26.10 by @phbnf in https://github.com/transparency-dev/tesseract/pull/972
* Bump Tessera to d37f8f4e21ae310b07b3841f24bae6d70b9c537a by @phbnf in https://github.com/transparency-dev/tesseract/pull/963
* Update to go1.26, and specify toolchain by @phbnf in https://github.com/transparency-dev/tesseract/pull/952
* Bump the all-deps group with 11 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/1009
* Bump the all-deps group with 6 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/1008
* Bump the all-deps group with 7 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/1004
* Bump the all-deps group with 7 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/1005
* Bump golang from 1.27.3-alpine3.23 to 1.27.4-alpine3.23 in /internal/hammer in the all-deps group across 1 directory by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/1003
* Bump the all-deps group across 2 directories with 1 update by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/993
* Bump the all-deps group with 9 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/994
* Bump the all-deps group with 6 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/989
* Bump the all-deps group with 9 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/990
* Bump golang from `8a50464` to `5d51133` in /internal/hammer in the all-deps group across 1 directory by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/988
* Bump the all-deps group with 10 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/983
* Bump the all-deps group with 4 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/981
* Bump the all-deps group across 1 directory with 5 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/974
* Bump the all-deps group across 2 directories with 2 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/980
* Bump github.com/go-jose/go-jose/v4 from 4.1.4 to 4.1.6 by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/978
* Bump the all-deps group with 10 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/975
* Bump the all-deps group across 1 directory with 6 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/960
* Bump golang from 1.27.1-alpine3.23 to 1.27.2-alpine3.23 in /internal/hammer in the all-deps group across 1 directory by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/959
* Bump the all-deps group with 2 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/971
* Bump the all-deps group with 13 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/961
* Bump the all-deps group with 14 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/956
* Bump the all-deps group with 10 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/954
* Bump golang from `d9e2f2f` to `0908ac9` in /internal/hammer in the all-deps group across 1 directory by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/953
* Bump the all-deps group with 4 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/955
* Bump the all-deps group across 1 directory with 5 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/950
* Bump the all-deps group across 1 directory with 30 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/951
* Bump the all-deps group across 2 directories with 1 update by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/949
* Bump the all-deps group with 4 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/943
* Bump aws-actions/configure-aws-credentials from 6.2.3 to 6.2.4 in the all-deps group by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/940
* Bump golang from 1.27.0-alpine3.23 to 1.27.1-alpine3.23 in /internal/hammer in the all-deps group across 1 directory by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/939
* Bump google.golang.org/grpc from 1.83.1 to 1.83.2 by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/938
* Bump the all-deps group with 4 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/930
* Bump the all-deps group with 11 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/929
* Bump the all-deps group with 5 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/928
* Bump golang from 1.26.6-alpine3.23 to 1.27.0-alpine3.23 in /internal/hammer in the all-deps group across 1 directory by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/927
* Bump the all-deps group with 11 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/926
* Bump the all-deps group with 4 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/925
* Bump golang from 1.26.5-alpine3.23 to 1.26.6-alpine3.23 in /internal/hammer in the all-deps group across 1 directory by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/924
* Bump github.com/aws/smithy-go from 1.27.6 to 1.27.7 in the all-deps group across 1 directory by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/922
* Bump the all-deps group across 1 directory with 14 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/919
* Bump the all-deps group with 5 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/914
* Bump the all-deps group with 5 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/908
* Bump the all-deps group with 10 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/909
* Bump the all-deps group across 1 directory with 17 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/907
* Bump the all-deps group with 9 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/906
* Bump the all-deps group with 5 updates by @dependabot[bot] in https://github.com/transparency-dev/tesseract/pull/904

#### Notable Tessera changes impacting TesseraCT

**Tessera Changelog**: https://github.com/transparency-dev/tessera/compare/d7b88fdfe3c0b2acf7769b39e67e85116e42e635...2dcea566afeffa62a37371c54ddcf6846425204a

* **Large payloads & batching**
  * Improve handling of large payloads (`tessera.ErrEntryTooLarge`) by @AlCutter in https://github.com/transparency-dev/tessera/pull/1316
  * AWS: Split large entry batches across Seq rows by @AlCutter in https://github.com/transparency-dev/tessera/pull/1288
* **Bug fixes & reliability**
  * Close resources opened by Tessera's storage drivers on shutdown by @grempe in https://github.com/transparency-dev/tessera/pull/1276
  * POSIX antispam: wait a tick after a follower error by @grempe in https://github.com/transparency-dev/tessera/pull/1303
  * Guard against error from badger antispam read by @AlCutter in https://github.com/transparency-dev/tessera/pull/1289
  * Witness: fix data race on a witness's old size by @grempe in https://github.com/transparency-dev/tessera/pull/1273
  * Witness: don't report the log's own signatures as the witness's by @grempe in https://github.com/transparency-dev/tessera/pull/1266
  * Client: release the connection after any response by @grempe in https://github.com/transparency-dev/tessera/pull/1246
  * AWS: keep idle MySQL connections by default by @grempe in https://github.com/transparency-dev/tessera/pull/1244
  * AWS & GCP: return wrapped `os.ErrNotExist` for missing objects/tiles by @grempe in https://github.com/transparency-dev/tessera/pull/1241 and @roger2hk in https://github.com/transparency-dev/tessera/pull/1260
  * AWS: don't send an empty `DeleteObjects` by @grempe in https://github.com/transparency-dev/tessera/pull/1238
  * Fix missing failed metric in `witnessCheckpoint` by @roger2hk in https://github.com/transparency-dev/tessera/pull/1218
  * GCP & AWS: fix double `BucketPrefix` on idempotent-write recovery by @eperrine-ant in https://github.com/transparency-dev/tessera/pull/1208
  * Fix `Await` hang when log has no checkpoint by @benbirt in https://github.com/transparency-dev/tessera/pull/1202
  * Fix `fetchLeafHashes` range/slice/rows.Err bugs by @roger2hk in https://github.com/transparency-dev/tessera/pull/1174, https://github.com/transparency-dev/tessera/pull/1175, and https://github.com/transparency-dev/tessera/pull/1176
  * Ensure partial resources implied by published checkpoint exist by @AlCutter in https://github.com/transparency-dev/tessera/pull/1057
  * Cosign zero sized checkpoints by @AlCutter in https://github.com/transparency-dev/tessera/pull/1044
* **Performance & GCP**
  * GCP: skip schema DDL when the Spanner schema already exists by @eperrine-ant in https://github.com/transparency-dev/tessera/pull/1138
  * POSIX: preallocate exact capacity in `marshalTlogEntryBundle` by @mhutchinson in https://github.com/transparency-dev/tessera/pull/1177
  * Enable "greedy" witnessing by @AlCutter in https://github.com/transparency-dev/tessera/pull/1110
  * Add checkpoint publication timeout in `AppendOptions` by @roger2hk in https://github.com/transparency-dev/tessera/pull/1122
  * Migrate away from GCP's deprecated OTel exporter by @AlCutter in https://github.com/transparency-dev/tessera/pull/1169

**Full Changelog**: https://github.com/transparency-dev/tesseract/compare/v0.2.0...v0.3.0
