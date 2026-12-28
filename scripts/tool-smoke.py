#!/usr/bin/env python3
"""Verify that pinned security tools detect controlled synthetic bad fixtures."""
from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = ROOT / ".tools" / "bin"
if os.environ.get("AUTH_GO_HOME"):
    GO_HOME = pathlib.Path(os.environ["AUTH_GO_HOME"])
elif os.environ.get("XDG_CACHE_HOME"):
    GO_HOME = pathlib.Path(os.environ["XDG_CACHE_HOME"]) / "routeforge" / "toolchains" / "go1.27.5"
elif os.uname().sysname == "Darwin":
    GO_HOME = pathlib.Path.home() / "Library" / "Caches" / "routeforge" / "toolchains" / "go1.27.5"
else:
    GO_HOME = pathlib.Path.home() / ".cache" / "routeforge" / "toolchains" / "go1.27.5"

ENV = os.environ.copy()
ENV["GOTOOLCHAIN"] = "local"
ENV["GOSUMDB"] = "sum.golang.org"
ENV["GOPROXY"] = "https://proxy.golang.org,direct"
ENV["PATH"] = f"{GO_HOME / 'bin'}:{BIN}:{ENV.get('PATH', '')}"
GO = GO_HOME / "bin" / "go"


def run(name: str, command: list[str | pathlib.Path], cwd: pathlib.Path, *, success: bool, marker: str | None = None) -> None:
    result = subprocess.run(
        [str(arg) for arg in command],
        cwd=cwd,
        env=ENV,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=180,
        check=False,
    )
    passed = (result.returncode == 0) == success
    if marker is not None:
        passed = passed and marker in result.stdout
    if not passed:
        # Do not print fixture secrets; tools are run with redaction where supported.
        raise RuntimeError(f"{name} failed its smoke expectation (exit={result.returncode}).\n{result.stdout[-4000:]}")
    print(f"PASS: {name} ({'clean' if success else 'expected detection'})")


def write_module(directory: pathlib.Path, module: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "go.mod").write_text(f"module {module}\n\ngo 1.27.0\n", encoding="utf-8")


def main() -> None:
    if not GO.is_file():
        raise SystemExit("Pinned Go 1.27.5 is missing; run make bootstrap-go")
    with tempfile.TemporaryDirectory(prefix="auth-g1-tool-smoke-") as temp:
        base = pathlib.Path(temp)

        lint = base / "lint"
        write_module(lint, "fixture.invalid/lint")
        (lint / "bad.go").write_text(
            'package lint\nimport "strings"\nfunc bad(s string) string { return strings.Title(s) }\n',
            encoding="utf-8",
        )
        run("staticcheck", [BIN / "staticcheck", "./..."], lint, success=False)
        run("golangci-lint", [BIN / "golangci-lint", "run", "--config", ROOT / ".golangci.yml", "./..."], lint, success=False)

        gosec = base / "gosec"
        write_module(gosec, "fixture.invalid/gosec")
        (gosec / "bad.go").write_text(
            'package gosec\nimport "math/rand"\nfunc weak() int { return rand.Int() }\n',
            encoding="utf-8",
        )
        run("gosec", [BIN / "gosec", "-severity", "medium", "-confidence", "medium", "./..."], gosec, success=False)

        leaks = base / "gitleaks"
        leaks.mkdir()
        fake_token = "ghp_" + "aBcD1234" + "eFgH5678" + "iJkL9012" + "mNoP3456" + "QrSt"
        (leaks / "fixture.txt").write_text(f"GITHUB_TOKEN={fake_token}\n", encoding="utf-8")
        run(
            "gitleaks",
            [BIN / "gitleaks", "dir", "--redact", "--config", ROOT / ".gitleaks.toml", leaks],
            base,
            success=False,
        )

        trivy = base / "trivy"
        trivy.mkdir()
        fake_aws_id = "".join(map(chr, [65, 75, 73, 65, 52, 72, 50, 77, 56, 81, 55, 80, 49, 86, 57, 90, 54, 88, 51, 65]))
        fake_aws_secret = "".join(map(chr, [119, 74, 97, 108, 114, 88, 85, 116, 110, 70, 69, 77, 73, 47, 75, 55, 77, 68, 69, 78, 71, 47, 98, 80, 120, 82, 102, 105, 67, 89, 69, 88, 65, 77, 80, 76, 69, 75, 69, 89]))
        (trivy / "fixture.txt").write_text(
            f'aws_access_key_id = "{fake_aws_id}"\n'
            f'aws_secret_access_key = "{fake_aws_secret}"\n',
            encoding="utf-8",
        )
        run("trivy-secret", [BIN / "trivy", "fs", "--scanners", "secret", "--exit-code", "1", trivy], base, success=False)

        vuln = base / "vuln"
        vuln.mkdir()
        (vuln / "go.mod").write_text(
            "module fixture.invalid/vuln\n\ngo 1.27.0\n\nrequire github.com/golang-jwt/jwt/v4 v4.4.2\n",
            encoding="utf-8",
        )
        (vuln / "main.go").write_text(
            'package main\nimport ("fmt"; "strings"; jwt "github.com/golang-jwt/jwt/v4")\n'
            'func main() { token := strings.Join([]string{'
            'string([]byte{101,121,74,104,98,71,99,105,79,105,74,73,85,122,73,49,78,105,74,57}), '
            'string([]byte{101,121,74,122,100,87,73,105,79,105,74,48,90,88,78,48,73,110,48}), '
            'string([]byte{115,105,103})}, "."); '
            '_, _, err := new(jwt.Parser).ParseUnverified(token, jwt.MapClaims{}); fmt.Println(err) }\n',
            encoding="utf-8",
        )
        subprocess.run([str(GO), "mod", "tidy"], cwd=vuln, env=ENV, check=True, timeout=180, capture_output=True, text=True)
        run("govulncheck", [BIN / "govulncheck", "./..."], vuln, success=False, marker="GO-2025-3553")

        buf = base / "buf"
        proto_dir = buf / "proto" / "fixture" / "v1"
        proto_dir.mkdir(parents=True)
        (buf / "buf.yaml").write_text(
            "version: v2\nmodules:\n  - path: proto\nlint:\n  use:\n    - STANDARD\n", encoding="utf-8"
        )
        proto = proto_dir / "test.proto"
        proto.write_text('syntax = "proto3";\npackage fixture.v1;\nmessage Test { string name = 1; }\n', encoding="utf-8")
        run("buf-valid", [BIN / "buf", "lint"], buf, success=True)
        proto.write_text('syntax = "proto3";\nmessage Test { string name = 1; }\n', encoding="utf-8")
        run("buf-invalid", [BIN / "buf", "lint"], buf, success=False)

        sbom = base / "sbom"
        sbom.mkdir()
        (sbom / "go.mod").write_text(
            "module fixture.invalid/sbom\n\ngo 1.27.0\n\nrequire github.com/golang-jwt/jwt/v4 v4.4.2\n",
            encoding="utf-8",
        )
        (sbom / "main.go").write_text(
            'package main\nimport jwt "github.com/golang-jwt/jwt/v4"\n'
            'func main() { _, _, _ = new(jwt.Parser).ParseUnverified("a.b.c", jwt.MapClaims{}) }\n',
            encoding="utf-8",
        )
        subprocess.run([str(GO), "mod", "tidy"], cwd=sbom, env=ENV, check=True, timeout=180, capture_output=True, text=True)
        bom = sbom / "bom.json"
        run("cyclonedx", [BIN / "cyclonedx-gomod", "mod", "-json", "-output", bom], sbom, success=True)
        if not bom.is_file() or bom.stat().st_size < 100:
            raise RuntimeError("CycloneDX produced no usable SBOM")

    print("PASS: all security-tool negative/positive smoke fixtures")


if __name__ == "__main__":
    main()
