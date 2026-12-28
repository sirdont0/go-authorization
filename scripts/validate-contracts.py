#!/usr/bin/env python3
"""Dependency-free semantic checks for the published v1 API contracts."""

from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def load_openapi(name: str) -> dict:
    path = ROOT / "api" / "openapi" / name
    with path.open(encoding="utf-8") as source:
        document = json.load(source)
    assert document.get("openapi") == "3.1.0", f"{name}: OpenAPI version must be 3.1.0"
    assert document.get("info", {}).get("version") == "1.0.0", f"{name}: contract version drift"
    return document


def check_auth(document: dict) -> None:
    paths = document["paths"]
    assert set(paths) == {"/v1/login", "/v1/logout"}
    login = paths["/v1/login"]["post"]
    logout = paths["/v1/logout"]["post"]
    assert login["operationId"] == "login"
    assert logout["operationId"] == "logout"
    assert "204" in login["responses"] and "401" in login["responses"]
    assert "429" in login["responses"] and "503" in login["responses"]
    assert logout["security"] == [{"sessionCookie": []}, {}]
    assert set(logout["responses"]) == {"204", "400", "415", "503"}
    scheme = document["components"]["securitySchemes"]["sessionCookie"]
    assert scheme["type"] == "apiKey" and scheme["in"] == "cookie" and scheme["name"] == "session"
    request = document["components"]["schemas"]["LoginRequest"]
    assert request["additionalProperties"] is False
    assert set(request["required"]) == {"username", "password"}
    assert request["properties"]["password"].get("writeOnly") is True


def check_orders(document: dict) -> None:
    paths = document["paths"]
    assert set(paths) == {"/v1/orders/{order_id}/confirmation"}
    operations = paths["/v1/orders/{order_id}/confirmation"]
    assert set(operations) == {"get"}, "only GET is allowed on the confirmation route"
    get = operations["get"]
    assert get["operationId"] == "getConfirmationView"
    assert get["security"] == [{"sessionCookie": []}]
    assert {"200", "401", "404", "405", "503"}.issubset(get["responses"])
    assert get["responses"]["404"]["$ref"].endswith("/NotFound")
    view = document["components"]["schemas"]["ConfirmationView"]
    assert view["additionalProperties"] is False
    assert "owner_subject_id" not in view["properties"]
    assert "tenant_id" not in view["properties"]
    assert view["properties"]["view_mode"].get("const") == "read_only"


def check_proto() -> None:
    path = ROOT / "api" / "proto" / "authz" / "v1" / "authorization.proto"
    source = path.read_text(encoding="utf-8")
    required = (
        "package authz.v1;",
        "service AuthorizationService {",
        "rpc Check(CheckRequest) returns (CheckResponse);",
        "ACTION_UNSPECIFIED = 0;",
        "DECISION_UNSPECIFIED = 0;",
        "DECISION_ALLOW = 1;",
        "DECISION_DENY = 2;",
        "DECISION_UNAUTHENTICATED = 3;",
        "message DecisionBinding {",
        "string request_id = 1;",
        "string caller_id = 8;",
        '"x-session-token"',
    )
    for item in required:
        assert item in source, f"authorization.proto: missing {item!r}"
    request = source.split("message CheckRequest {", 1)[1].split("}\n", 1)[0]
    for forbidden in ("user_id", "principal_id", "caller_id", "session_token ="):
        assert forbidden not in request, f"CheckRequest must not accept {forbidden}"


def main() -> None:
    check_auth(load_openapi("auth.v1.json"))
    check_orders(load_openapi("orders.v1.json"))
    check_proto()
    print("PASS: login/logout, cookie security, PEP route, response mapping and decision binding checks")


if __name__ == "__main__":
    main()
