#!/usr/bin/env zsh
(
  set -euo pipefail
  cd /Users/apple/.gemini/antigravity/scratch/agent-gateway

  SERVICE="nexora-guard-local"
  DOCKER_BIN="/Applications/Docker.app/Contents/Resources/bin/docker"
  ENV_FILE=".env"
  TMP_DIR="$(mktemp -d)"
  TMP_ENV=""

  cleanup() {
    local exit_code=$?
    unset PG_PASS ADMIN_TOKEN AGENT_TOKEN ADMIN_HASH AGENT_HASH CONFIRM 2>/dev/null || true
    [[ -n "${TMP_ENV}" && -e "${TMP_ENV}" ]] && rm -f "${TMP_ENV}"
    [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]] && rm -rf "${TMP_DIR}"
    if [[ $exit_code -ne 0 ]]; then
      echo "ERROR: Setup failed (exit $exit_code). Temporary files removed and secret variables cleared." >&2
    fi
  }
  trap cleanup EXIT INT TERM

  # 1. Pre-flight checks
  command -v swiftc  >/dev/null || { echo "Missing swiftc (install with: xcode-select --install)" >&2; exit 1; }
  command -v openssl >/dev/null || { echo "Missing openssl" >&2; exit 1; }
  command -v shasum  >/dev/null || { echo "Missing shasum" >&2; exit 1; }
  command -v git     >/dev/null || { echo "Missing git" >&2; exit 1; }
  [[ -x "$DOCKER_BIN" ]]        || { echo "Missing Docker CLI at $DOCKER_BIN" >&2; exit 1; }

  # 2. Verify .env is Git-ignored before doing anything
  git check-ignore -q "$ENV_FILE" || { echo "Refusing to proceed: $ENV_FILE is not ignored by Git." >&2; exit 1; }

  # 3. Refuse to overwrite an existing .env without explicit confirmation
  if [[ -e "$ENV_FILE" ]]; then
    printf "Existing %s found. Type OVERWRITE to replace it (anything else aborts): " "$ENV_FILE"
    read -r CONFIRM
    if [[ "$CONFIRM" != "OVERWRITE" ]]; then
      echo "Aborted without modifying $ENV_FILE or Keychain."
      exit 1
    fi
  fi

  # 4. Compile temporary Swift Security.framework helper (reads secret from stdin only)
  cat > "${TMP_DIR}/set_keychain.swift" <<'SWIFT'
import Foundation
import Security

guard CommandLine.arguments.count == 3 else {
    fputs("Usage: set_keychain <service> <account>\n", stderr)
    exit(2)
}

let service = CommandLine.arguments[1]
let account = CommandLine.arguments[2]

var data = FileHandle.standardInput.readDataToEndOfFile()
defer {
    if !data.isEmpty {
        data.resetBytes(in: 0..<data.count)
    }
}

guard !data.isEmpty else {
    fputs("Empty secret on stdin\n", stderr)
    exit(2)
}

let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: service,
    kSecAttrAccount as String: account,
]
let attributes: [String: Any] = [
    kSecValueData as String: data,
]

let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
if updateStatus == errSecItemNotFound {
    var addQuery = query
    addQuery[kSecValueData as String] = data
    let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
    guard addStatus == errSecSuccess else {
        fputs("Keychain SecItemAdd failed (OSStatus \(addStatus))\n", stderr)
        exit(1)
    }
} else if updateStatus != errSecSuccess {
    fputs("Keychain SecItemUpdate failed (OSStatus \(updateStatus))\n", stderr)
    exit(1)
}
SWIFT
  swiftc -O "${TMP_DIR}/set_keychain.swift" -o "${TMP_DIR}/set_keychain"

  # 5. Generate strong URL-safe credentials (48 hex chars = 192 bits each) and SHA-256 hashes
  PG_PASS="$(openssl rand -hex 24)"
  ADMIN_TOKEN="$(openssl rand -hex 24)"
  AGENT_TOKEN="$(openssl rand -hex 24)"
  ADMIN_HASH="$(printf '%s' "$ADMIN_TOKEN" | shasum -a 256 | awk '{print $1}')"
  AGENT_HASH="$(printf '%s' "$AGENT_TOKEN" | shasum -a 256 | awk '{print $1}')"

  # 6. Write temporary .env file with restrictive permissions (hashes only for admin & agent)
  umask 077
  TMP_ENV="$(mktemp ".env.tmp.XXXXXX")"
  cat > "$TMP_ENV" <<EOF
NODE_ENV=production
POSTGRES_PASSWORD=${PG_PASS}

GATEWAY_ADMIN_TOKENS=
GATEWAY_ADMIN_TOKEN=
GATEWAY_ADMIN_TOKEN_HASHES='{"alice":"${ADMIN_HASH}"}'

GATEWAY_AGENT_TOKENS=
GATEWAY_AGENT_TOKEN_HASHES='{"notes-agent":"${AGENT_HASH}"}'

ALLOW_INSECURE_DEV_AUTH=false
APPROVAL_TTL_MS=300000
ALLOWED_ORIGINS=http://localhost:5173,http://127.0.0.1:5173

UPSTREAM_MODE=mcp
MCP_REQUEST_TIMEOUT_MS=10000
MCP_MAX_RESPONSE_BYTES=262144
MCP_MAX_TOOLS_PER_SERVER=200
MCP_UPSTREAM_SERVERS='[{"id":"notes","transport":"stdio","command":"node","args":["src/demo-mcp-server.mjs"]}]'

VITE_GATEWAY_URL=http://localhost:8080
EOF
  chmod 600 "$TMP_ENV"

  # 7. Validate temporary .env with Docker Compose (--quiet only; never prints secrets)
  "$DOCKER_BIN" compose --env-file "$TMP_ENV" config --quiet

  # 8. Store plaintext credentials in macOS Keychain via stdin (fails immediately on error)
  printf '%s' "$PG_PASS"     | "${TMP_DIR}/set_keychain" "$SERVICE" "postgres-password"
  printf '%s' "$ADMIN_TOKEN" | "${TMP_DIR}/set_keychain" "$SERVICE" "admin-alice"
  printf '%s' "$AGENT_TOKEN" | "${TMP_DIR}/set_keychain" "$SERVICE" "agent-notes-agent"

  # 9. Atomically install validated .env and verify final permissions & git ignore
  mv -f "$TMP_ENV" "$ENV_FILE"
  TMP_ENV=""
  test "$(stat -f '%Lp' "$ENV_FILE")" = "600" || { echo "Permission check failed for $ENV_FILE" >&2; exit 1; }
  git check-ignore -q "$ENV_FILE" || { echo "Git ignore check failed for $ENV_FILE" >&2; exit 1; }


  echo "OK: Credentials stored in macOS Keychain and .env installed (mode 600, gitignored, compose valid)."
)
