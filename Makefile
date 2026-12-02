# stella-sign: firmador digital PAdES de la UNSCH (servidor + agente local).
# `make help` lista los objetivos; los comentarios "# " encima de cada grupo son su ayuda.

SHELL := /bin/bash
CARGO ?= cargo
VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
IMAGE ?= stella-sign-server
DIST ?= dist
# Puertos de desarrollo
SERVER_PORT ?= 8080
OTLP_GRPC ?= 4317

.DEFAULT_GOAL := help
.PHONY: help version dev/setup run/server run/agent dev build release check fmt fmt/fix lint arch test \
        test/out test/pdfs config/check key/generate key/hash docker/build docker/run \
        observability/up observability/down doc clean \
        package/config package/macos package/linux package/windows github/config

# Información
help:
	@awk '/^# /{h=substr($$0,3);next} /^[a-zA-Z_\/-]+:/{if(h!=""){printf "%s%s\n",(n++?"\n":""),h;h=""} sub(/:.*/,"");print "  make "$$0}' $(MAKEFILE_LIST)

version:
	@echo $(VERSION)

# Desarrollo: config local con la PKI de prueba (testdata/test/pki), servidor y agente
dev/setup:
	@test ! -f config/server.local.toml || { echo "config/server.local.toml ya existe (bórralo para regenerarlo)"; exit 1; }
	@$(CARGO) build -q -p stella-sign-server
	@KEY=$$(./target/debug/stella-sign-server key generate | sed -n 3p | tr -d ' '); \
	 HASH=$$(./target/debug/stella-sign-server key hash "$$KEY"); \
	 printf '%s\n' \
	  '# Desarrollo: PKI de prueba, NO usar en producción. Generado por `make dev/setup`.' \
	  '[signing]' \
	  'trust_anchors = ["testdata/test/pki/root-ca.pem"]' \
	  'validation_online = false' \
	  '' \
	  '[telemetry.log]' \
	  'format = "pretty"' \
	  '' \
	  '[[certificates]]' \
	  'id = "prueba"' \
	  'pfx = "testdata/test/pki/fir.p12"' \
	  'password_env = "STELLA_DEV_PFX_PASSWORD"' \
	  '' \
	  '[[clients]]' \
	  'id = "dev"' \
	  'name = "Desarrollo"' \
	  "key_sha256 = \"$$HASH\"" \
	  'certificates = ["prueba"]' > config/server.local.toml; \
	 echo "Creado config/server.local.toml"; \
	 echo "API key de desarrollo: $$KEY"; \
	 echo "Prueba: make run/server  y luego"; \
	 echo "  curl -H 'Authorization: Bearer $$KEY' -F document=@testdata/pdf/vertical.pdf -o firmado.pdf localhost:$(SERVER_PORT)/v1/sign"

run/server:
	STELLA_DEV_PFX_PASSWORD=$${STELLA_DEV_PFX_PASSWORD:-prueba123} $(CARGO) run -p stella-sign-server -- serve

run/agent:
	STELLA_CONFIG_DIR=$${STELLA_CONFIG_DIR:-config} $(CARGO) run -p stella-sign-agent -- serve

# Servidor con OpenTelemetry hacia el colector local (make observability/up)
dev:
	STELLA_DEV_PFX_PASSWORD=$${STELLA_DEV_PFX_PASSWORD:-prueba123} \
	STELLA__TELEMETRY__OTLP__ENABLED=true \
	STELLA__TELEMETRY__OTLP__ENDPOINT=http://localhost:$(OTLP_GRPC) \
	$(CARGO) run -p stella-sign-server -- serve

# Compilación: debug, y release para el sistema actual en dist/
build:
	$(CARGO) build --workspace --locked

release:
	$(CARGO) build --release --locked -p stella-sign-server -p stella-sign-agent
	@mkdir -p $(DIST)
	@for b in stella-sign-server stella-sign-agent; do \
	  src=target/release/$$b; test -f $$src.exe && src=$$src.exe; \
	  cp $$src $(DIST)/; echo "$(DIST)/$$(basename $$src)"; done

# Instaladores del agente en dist/ (AGENT_ALLOWED_ORIGINS="https://*.unsch.edu.pe")
package/config:
	@packaging/agent-config.sh $(DIST)/agent.toml

package/macos: package/config
	$(CARGO) build --release --locked -p stella-sign-agent --target aarch64-apple-darwin
	$(CARGO) build --release --locked -p stella-sign-agent --target x86_64-apple-darwin
	@mkdir -p target/universal
	lipo -create -output target/universal/stella-sign-agent \
	  target/aarch64-apple-darwin/release/stella-sign-agent target/x86_64-apple-darwin/release/stella-sign-agent
	@packaging/macos/build-pkg.sh $(VERSION) target/universal/stella-sign-agent $(DIST)/agent.toml $(DIST)

package/linux: package/config
	$(CARGO) build --release --locked -p stella-sign-agent
	@rm -rf $(DIST)/stella-sign-agent-$(VERSION)-linux-x64 && mkdir -p $(DIST)/stella-sign-agent-$(VERSION)-linux-x64
	@cp target/release/stella-sign-agent $(DIST)/agent.toml packaging/linux/install.sh $(DIST)/stella-sign-agent-$(VERSION)-linux-x64/
	tar -C $(DIST) -czf $(DIST)/stella-sign-agent-$(VERSION)-linux-x64.tar.gz stella-sign-agent-$(VERSION)-linux-x64
	@rm -rf $(DIST)/stella-sign-agent-$(VERSION)-linux-x64
	@echo $(DIST)/stella-sign-agent-$(VERSION)-linux-x64.tar.gz

# En Windows (Git Bash) con Inno Setup 6 (ISCC en el PATH)
package/windows: package/config
	$(CARGO) build --release --locked -p stella-sign-agent
	MSYS2_ARG_CONV_EXCL='*' ISCC /DAppVersion=$(VERSION) /DFileVersion=$(firstword $(subst -, ,$(VERSION))) \
	  /DBinDir="$$(cygpath -w "$$PWD/target/release")" \
	  /DConfigFile="$$(cygpath -w "$$PWD/$(DIST)/agent.toml")" \
	  /DOutDir="$$(cygpath -w "$$PWD/$(DIST)")" \
	  "$$(cygpath -w "$$PWD/packaging/windows/stella-sign-agent.iss")"

# Configuración de la CI en GitHub desde un .env (ENV=.env.prod; plantilla: .env.example)
ENV ?= .env.prod
GH_SECRETS := R2_ACCOUNT_ID R2_ACCESS_KEY_ID R2_SECRET_ACCESS_KEY
github/config:
	@test -f $(ENV) || { echo "falta $(ENV): cp .env.example $(ENV) y complétalo"; exit 1; }
	@set -euo pipefail; while IFS= read -r line; do \
	  [[ $$line =~ ^([A-Z0-9_]+)=(.*)$$ ]] || continue; k=$${BASH_REMATCH[1]}; v=$${BASH_REMATCH[2]}; \
	  [ -n "$$v" ] || { echo "  $$k vacío, se omite"; continue; }; \
	  if [[ " $(GH_SECRETS) " == *" $$k "* ]]; then printf '%s' "$$v" | gh secret set "$$k"; \
	  else gh variable set "$$k" --body "$$v"; gh secret delete "$$k" >/dev/null 2>&1 || true; fi; \
	done < $(ENV)

# Calidad (lo mismo que la CI): formato, clippy, arquitectura hexagonal y pruebas
check: fmt lint arch test

fmt:
	$(CARGO) fmt --all --check

fmt/fix:
	$(CARGO) fmt --all

lint:
	$(CARGO) clippy --workspace --all-targets --locked -- -D warnings

arch:
	@python3 -I scripts/check-arch.py

test:
	$(CARGO) test --workspace --locked

# Pruebas que dejan los PDF firmados en target/test-out/ para revisarlos a ojo
test/out:
	$(CARGO) test -p stella-sign-server --test api --locked
	@ls -1 target/test-out/

# Regenera los PDF de prueba (en inglés) con guías: testdata/pdf/vertical.pdf y horizontal.pdf
test/pdfs:
	python3 -I scripts/make-test-pdfs.py

# Operación: validar la configuración y crear API keys (CLIENT=sga CERTS=unsch,otro)
config/check:
	$(CARGO) run -q -p stella-sign-server -- config check

key/generate:
	@$(CARGO) run -q -p stella-sign-server -- key generate --client $${CLIENT:-nuevo-sistema} --certificates $${CERTS:-*}

key/hash:
	@test -n "$(KEY)" || { echo "Uso: make key/hash KEY=stk_..."; exit 1; }
	@$(CARGO) run -q -p stella-sign-server -- key hash "$(KEY)"

# Imagen del servidor
docker/build:
	docker build -t $(IMAGE):$(VERSION) -t $(IMAGE):latest .

docker/run:
	docker run --rm -p $(SERVER_PORT):8080 -v $$PWD/config:/app/config:ro $(IMAGE):$(VERSION)

# Observabilidad local: colector OTLP + Grafana (trazas, métricas y logs) en http://localhost:3000
observability/up:
	docker compose up -d --wait otel-lgtm
	@echo "Grafana: http://localhost:3000  ·  OTLP gRPC :4317 / HTTP :4318  ·  luego: make dev"

observability/down:
	docker compose down

# Documentación de los crates y limpieza
doc:
	$(CARGO) doc --workspace --no-deps --open

clean:
	$(CARGO) clean
	rm -rf $(DIST)
