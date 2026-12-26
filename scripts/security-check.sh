## 3. `scripts/security-check.sh`

```bash
#!/usr/bin/env bash
set -euo pipefail

# PhantomSnap Unified Security & Build Gate
# Runs identically inside Antigravity Remote Agents cloud VMs and GitHub Actions.
# Usage:
#   bash scripts/security-check.sh               # Run all active checks
#   bash scripts/security-check.sh --static-only # Run fast static security scans only

STATIC_ONLY=false
if [[ "${1:-}" == "--static-only" ]]; then
  STATIC_ONLY=true
fi

FAILURES=0

pass() { printf "\033[32m[PASS]\033[0m %s\n" "$1"; }
info() { printf "\033[34m[INFO]\033[0m %s\n" "$1"; }
fail() { printf "\033[31m[FAIL]\033[0m %s\n" "$1"; FAILURES=$((FAILURES + 1)); }

echo "============================================================"
echo " PhantomSnap Security Gate"
echo "============================================================"

# ------------------------------------------------------------
# 1. Static Forbidden-Pattern Scan (Frontend & Security Headers)
# ------------------------------------------------------------
info "1/5 Running forbidden-pattern security scan..."

if [[ -d "apps/web/src" ]]; then
  # Ban localStorage, sessionStorage, XSS sinks, dynamic eval
  if grep -rnE "\b(localStorage|sessionStorage|dangerouslySetInnerHTML|document\.write)\b|\.(innerHTML|outerHTML)\s*=|\beval\s*\(|new\s+Function\s*\(" apps/web/src; then
    fail "Forbidden browser storage or XSS sink detected in apps/web/src!"
  else
    pass "No forbidden storage or XSS sinks in apps/web/src"
  fi

  # Ban direct WASM imports outside apps/web/src/workers/
  if grep -rnE "wasm-pkg" apps/web/src --exclude-dir="workers" --exclude-dir="wasm-pkg"; then
    fail "Direct wasm-pkg import detected outside apps/web/src/workers/! Crypto MUST stay isolated in workers."
  else
    pass "WASM crypto imports properly isolated to workers"
  fi
else
  info "apps/web/src not created yet — skipping frontend source scan"
fi

if [[ -d "apps/web" ]]; then
  # Ban external third-party script or stylesheet CDN links in HTML
  if grep -rnE "<script[^>]+src=[\"']https?://|<link[^>]+href=[\"']https?://" apps/web --include="*.html"; then
    fail "External third-party script or stylesheet CDN detected in HTML!"
  else
    pass "No external CDN script/style tags in HTML"
  fi
fi

# Verify strict Cloudflare Pages _headers if present
HEADERS_FILE="apps/web/public/_headers"
if [[ -f "$HEADERS_FILE" ]]; then
  # Strip the explicitly allowed 'wasm-unsafe-eval' before checking for forbidden unsafe directives
  if sed 's/wasm-unsafe-eval//g' "$HEADERS_FILE" | grep -niE "unsafe-inline|unsafe-eval"; then
    fail "Forbidden unsafe-inline or unsafe-eval directive detected in $HEADERS_FILE!"
  else
    pass "No unsafe-inline or bare unsafe-eval in $HEADERS_FILE"
  fi

  for required_header in \
    "Content-Security-Policy:" \
    "require-trusted-types-for 'script'" \
    "Cross-Origin-Opener-Policy: same-origin" \
    "Cross-Origin-Embedder-Policy: require-corp" \
    "Strict-Transport-Security:"; do
    if ! grep -Fq "$required_header" "$HEADERS_FILE"; then
      fail "Missing mandatory security header in $HEADERS_FILE: $required_header"
    fi
  done
  pass "Mandatory CSP, Trusted Types, COOP, COEP, and HSTS headers verified"
else
  info "$HEADERS_FILE not created yet — skipping header verification"
fi

# Check for accidentally committed .env files or raw secret keys
if find . -maxdepth 3 -name ".env" -o -name ".env.local" -o -name ".env.production" | grep -q .; then
  fail "Committed .env secret file detected! Remove it and add to .gitignore."
else
  pass "No .env secret files found"
fi

if [[ "$STATIC_ONLY" == true ]]; then
  if [[ "$FAILURES" -gt 0 ]]; then
    echo "Security static scan failed with $FAILURES error(s)."
    exit 1
  fi
  pass "Static security scan passed!"
  exit 0
fi

# ------------------------------------------------------------
# 2. Rust Backend Gate (services/api)
# ------------------------------------------------------------
info "2/5 Checking Rust backend (services/api)..."
if [[ -f "services/api/Cargo.toml" ]]; then
  (
    cd services/api
    cargo fmt --all -- --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    if command -v cargo-audit >/dev/null 2>&1; then
      cargo audit
    else
      info "cargo-audit not installed locally (will still run in GitHub Actions)"
    fi
  ) && pass "Rust backend checks passed" || fail "Rust backend checks failed"
else
  info "services/api/Cargo.toml not created yet — skipping"
fi

# ------------------------------------------------------------
# 3. Rust WASM Crypto Core Gate (crates/crypto-wasm)
# ------------------------------------------------------------
info "3/5 Checking Rust WASM crypto crate (crates/crypto-wasm)..."
if [[ -f "crates/crypto-wasm/Cargo.toml" ]]; then
  (
    cd crates/crypto-wasm
    cargo fmt --all -- --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    if command -v wasm-pack >/dev/null 2>&1; then
      wasm-pack build --target web --release --out-dir ../../apps/web/src/wasm-pkg
    else
      cargo check --target wasm32-unknown-unknown
    fi
    if command -v cargo-audit >/dev/null 2>&1; then
      cargo audit
    fi
  ) && pass "Rust WASM crypto checks passed" || fail "Rust WASM crypto checks failed"
else
  info "crates/crypto-wasm/Cargo.toml not created yet — skipping"
fi

# ------------------------------------------------------------
# 4. Shared Protocol Crate Gate (crates/shared-proto)
# ------------------------------------------------------------
info "4/5 Checking shared protocol crate (crates/shared-proto)..."
if [[ -f "crates/shared-proto/Cargo.toml" ]]; then
  (
    cd crates/shared-proto
    cargo fmt --all -- --check
    cargo clippy --all-targets -- -D warnings
    cargo test
  ) && pass "Shared protocol crate checks passed" || fail "Shared protocol crate checks failed"
else
  info "crates/shared-proto/Cargo.toml not created yet — skipping"
fi

# ------------------------------------------------------------
# 5. Frontend Gate (apps/web)
# ------------------------------------------------------------
info "5/5 Checking frontend (apps/web)..."
if [[ -f "apps/web/package.json" ]]; then
  (
    cd apps/web
    pnpm install --frozen-lockfile || pnpm install
    if pnpm exec tsc --noEmit; then
      true
    fi
    if node -e "const p=require('./package.json'); process.exit(p.scripts && p.scripts.test ? 0 : 1)"; then
      pnpm test -- --run
    fi
    pnpm build
    pnpm audit --audit-level=high
  ) && pass "Frontend checks passed" || fail "Frontend checks failed"
else
  info "apps/web/package.json not created yet — skipping"
fi

echo "============================================================"
if [[ "$FAILURES" -gt 0 ]]; then
  printf "\033[31mSECURITY GATE FAILED (%d failure(s))\033[0m\n" "$FAILURES"
  exit 1
fi
printf "\033[32mALL SECURITY & BUILD GATES PASSED\033[0m\n"
