#!/usr/bin/env python3
"""Hexagonal architecture rules, checked on `cargo metadata` (run by `make arch` and `make check`).

  domain       no workspace deps, no infrastructure crates
  core         (application, pades, stamp, x509) depends only inward; no I/O crates
  adapters     depend on the core only, never on another adapter
  platform     depends on no workspace crate
  runtime/services: composition roots, may depend on anything

Dev-dependencies are ignored (tests may use real adapters).
"""
import json
import subprocess
import sys

DOMAIN = "sign-domain"
CORE = {DOMAIN, "sign-application", "sign-pades", "sign-stamp", "sign-x509"}
PLATFORM = "sign-platform"
# Crates that mean I/O or a framework: forbidden in the core.
INFRA = {
    "tokio", "axum", "tower", "tower-http", "hyper", "reqwest", "config", "clap",
    "pcsc", "security-framework", "windows-sys", "tracing-subscriber",
    "opentelemetry", "opentelemetry_sdk", "opentelemetry-otlp", "tracing-opentelemetry",
}

meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--format-version", "1", "--no-deps", "--offline"]))
members = {p["name"]: p for p in meta["packages"]}
errors = []


def normal_deps(pkg):
    return [d["name"] for d in pkg["dependencies"] if d.get("kind") is None]


def layer(pkg):
    path = pkg["manifest_path"]
    if pkg["name"] in CORE:
        return "core"
    if "/crates/adapters/" in path:
        return "adapter"
    if pkg["name"] == PLATFORM:
        return "platform"
    return "root"


for name, pkg in sorted(members.items()):
    kind = layer(pkg)
    deps = normal_deps(pkg)
    internal = [d for d in deps if d in members]
    if name == DOMAIN and internal:
        errors.append(f"{name}: el dominio no depende de otros crates del workspace ({internal})")
    if kind == "core":
        for d in internal:
            if d not in CORE:
                errors.append(f"{name} (núcleo) depende de {d}, fuera del núcleo")
        for d in deps:
            if d in INFRA:
                errors.append(f"{name} (núcleo) depende de infraestructura: {d}")
    elif kind == "adapter":
        for d in internal:
            if d not in CORE:
                errors.append(f"{name} (adaptador) depende de {d}: un adaptador solo depende del núcleo")
    elif kind == "platform" and internal:
        errors.append(f"{name} no debe depender de crates del workspace ({internal})")

if errors:
    print("Arquitectura hexagonal: reglas incumplidas", file=sys.stderr)
    for e in errors:
        print(f"  - {e}", file=sys.stderr)
    sys.exit(1)
print(f"Arquitectura hexagonal OK ({len(members)} crates)")
