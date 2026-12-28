# Dependency license detection — 28.12.2026

## Scope and method

Preliminary automated inventory produced with the repository-pinned CycloneDX GoMod 1.12.0 tool:

```sh
cyclonedx-gomod mod -licenses -test -json -output evidence/go.mod.cdx.json .
```

The detected identifiers are stored in CycloneDX `evidence.licenses`, not asserted as definitive legal conclusions. The scan covers the 12 external modules in the current Go package graph (runtime and test imports). `go list -m all` resolves 51 module-graph entries including the root module; this artifact does **not** constitute a manual license review of every resolved/transitive module.

## Published CycloneDX artifact

A sanitized CycloneDX JSON export is published as [go.mod.cdx.json](go.mod.cdx.json). It was generated after source commit `0bbbb318a6374f8190c9dad54e89161422e8b95b` with `-licenses -test`; it contains 12 external package-graph components and license evidence. The root module has no detected license because this private repository has no `LICENSE` file.

## Detected licenses

| Module | Version | Detected license |
|---|---|---|
| `github.com/jackc/pgpassfile` | `v1.0.0` | MIT |
| `github.com/jackc/pgservicefile` | `v0.0.0-20240606120523-5a60cdf6a761` | MIT |
| `github.com/jackc/pgx/v5` | `v5.14.0` | MIT |
| `github.com/jackc/puddle/v2` | `v2.2.4` | MIT |
| `golang.org/x/crypto` | `v0.62.0` | BSD-3-Clause |
| `golang.org/x/net` | `v0.65.0` | BSD-3-Clause |
| `golang.org/x/sync` | `v0.25.0` | BSD-3-Clause |
| `golang.org/x/sys` | `v0.51.0` | BSD-3-Clause |
| `golang.org/x/text` | `v0.45.0` | BSD-3-Clause |
| `google.golang.org/genproto/googleapis/rpc` | `v0.0.0-20260817212433-ac3dfec99bb1` | Apache-2.0 |
| `google.golang.org/grpc` | `v1.85.1` | Apache-2.0 |
| `google.golang.org/protobuf` | `v1.36.12` | BSD-3-Clause |

Summary: 4 MIT, 6 BSD-3-Clause, 2 Apache-2.0 detections among the 12 external package-graph components.

## Limitations and required review

- The repository's own module has no `LICENSE` file and no redistribution license has been selected. This is currently a private repository; do not infer an open-source license.
- License detection is heuristic evidence. A reviewer must inspect the license texts, copyright notices, NOTICE files, attribution and applicable obligations before distribution.
- The remaining resolved module-graph entries outside the imported package graph have not been individually reviewed in this inventory.
- This report says nothing about Russian BDU applicability, vulnerabilities, cryptographic certification, or regulatory compliance.

**Status: preliminary automated detection only. Independent legal/license review and full resolved-module review remain open under G10.**
