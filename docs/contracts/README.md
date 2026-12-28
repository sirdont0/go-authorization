# Contract baseline

`authz-v1.binpb` is the frozen descriptor baseline for the private repository's v1 contract. It was regenerated on 28.12.2026 after the temporary `example.com/authorization-service` Go module path was replaced with the repository's final module path. The only descriptor difference was the `go_package` option: the Protobuf package, messages, RPC method and wire fields did not change. This was done before the repository had external consumers or a public release, so no published client contract was migrated.

Do not regenerate this baseline as a routine way to silence compatibility failures. Any later incompatible Protobuf or generated-Go package change must be reviewed deliberately and introduced through an explicitly versioned contract change.
