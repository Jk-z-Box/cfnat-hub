#!/usr/bin/env bash
set -euo pipefail

# Unified release script for cfnat-hub.
# Enforces explicit --scope node|server|both, verifies changed paths against git diff,
# inherits the unchanged component's version/tag from the previous GitHub Release manifest,
# embeds <!-- cfnat-hub-manifest:{...} --> in the Release body, builds & uploads ONLY the
# requested scope's binaries + SHA256SUMS, and re-fetches the Release to verify everything.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_SLUG="Jk-z-Box/cfnat-hub"
GO_BIN="${GO_BIN:-}"
if [ -z "$GO_BIN" ]; then
  if [ -x "/Users/jason/.gemini/antigravity/scratch/.tools/go/bin/go" ]; then
    GO_BIN="/Users/jason/.gemini/antigravity/scratch/.tools/go/bin/go"
  else
    GO_BIN="$(command -v go)"
  fi
fi

TAG=""
SCOPE=""
PREV_TAG=""
NOTES=""
NOTES_FILE=""
DRY_RUN=0
SKIP_TESTS=0
FORCE=0

usage() {
  cat <<'EOF'
Usage: ./scripts/release.sh --tag vX.Y.Z --scope node|server|both [options]

Required:
  --tag <vX.Y.Z>       Target release tag (e.g. v1.13.5)
  --scope <scope>      Component scope: node | server | both

Options:
  --prev-tag <tag>     Previous release tag for diff check & manifest inheritance (default: latest git tag)
  --notes <text>       Release notes markdown string
  --notes-file <path>  File containing release notes markdown
  --dry-run            Inspect diff, compute manifest & asset list without tagging/building/uploading
  --skip-tests         Skip `go test -race ./...`
  --force              Allow scope mismatch against git diff
  -h, --help           Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --tag) TAG="${2:-}"; shift 2 ;;
    --scope) SCOPE="${2:-}"; shift 2 ;;
    --prev-tag) PREV_TAG="${2:-}"; shift 2 ;;
    --notes) NOTES="${2:-}"; shift 2 ;;
    --notes-file) NOTES_FILE="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ -z "$TAG" ] || [ -z "$SCOPE" ]; then
  echo "ERROR: --tag and --scope are required." >&2
  usage >&2
  exit 2
fi

if ! [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)?$ ]]; then
  echo "ERROR: invalid --tag '$TAG' (expected vX.Y.Z)." >&2
  exit 2
fi

case "$SCOPE" in
  node|server|both) ;;
  *) echo "ERROR: invalid --scope '$SCOPE' (expected node|server|both)." >&2; exit 2 ;;
esac

if [ -n "$NOTES_FILE" ]; then
  if [ ! -f "$NOTES_FILE" ]; then
    echo "ERROR: --notes-file not found: $NOTES_FILE" >&2
    exit 2
  fi
  NOTES="$(cat "$NOTES_FILE")"
fi

cd "$REPO_ROOT"

if [ -z "$PREV_TAG" ]; then
  PREV_TAG="$(git tag --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+' | grep -v "^${TAG}$" | head -n1 || true)"
fi
if [ -z "$PREV_TAG" ]; then
  echo "ERROR: could not determine previous tag; pass --prev-tag explicitly." >&2
  exit 2
fi

echo "==> Release plan: tag=${TAG} scope=${SCOPE} prev_tag=${PREV_TAG} dry_run=${DRY_RUN}"

# 1. Analyze changed paths between PREV_TAG and HEAD
CHANGED_SERVER=0
CHANGED_NODE=0
CHANGED_SHARED=0
DIFF_FILES="$(git diff --name-only "${PREV_TAG}..HEAD" || true)"

if [ -n "$DIFF_FILES" ]; then
  while IFS= read -r f; do
    case "$f" in
      cmd/cfnat-hub-server/*|internal/server/*)
        CHANGED_SERVER=1 ;;
      cmd/cfnat/*|internal/app/*|internal/hubclient/*|internal/scanner/*|internal/proxy/*|internal/cloudflare/*|internal/nodeota/*)
        CHANGED_NODE=1 ;;
      internal/config/*|internal/hubproto/*|internal/region/*|internal/update/*|internal/shodan/*)
        CHANGED_SHARED=1 ;;
    esac
  done <<< "$DIFF_FILES"
fi

echo "==> Diff detection (${PREV_TAG}..HEAD): server=${CHANGED_SERVER} node=${CHANGED_NODE} shared=${CHANGED_SHARED}"

REQ_SERVER=0
REQ_NODE=0
if [ "$CHANGED_SERVER" -eq 1 ] || [ "$CHANGED_SHARED" -eq 1 ]; then REQ_SERVER=1; fi
if [ "$CHANGED_NODE" -eq 1 ] || [ "$CHANGED_SHARED" -eq 1 ]; then REQ_NODE=1; fi

MISMATCH=0
if [ "$REQ_SERVER" -eq 1 ] && [ "$SCOPE" = "node" ]; then
  echo "ERROR: diff modifies server/shared code, so --scope node is unsafe (use both or server)." >&2
  MISMATCH=1
fi
if [ "$REQ_NODE" -eq 1 ] && [ "$SCOPE" = "server" ]; then
  echo "ERROR: diff modifies node/shared code, so --scope server is unsafe (use both or node)." >&2
  MISMATCH=1
fi

if [ "$MISMATCH" -eq 1 ] && [ "$FORCE" -ne 1 ]; then
  echo "Aborting. Pass --force only if you intentionally override the detected scope." >&2
  exit 1
fi
if [ "$MISMATCH" -eq 1 ] && [ "$FORCE" -eq 1 ]; then
  echo "WARN: overriding scope mismatch due to --force." >&2
fi

# 2. Obtain GitHub token in memory (never use $GITHUB_TOKEN which may be stale, never persist to disk)
TOKEN="${RELEASE_GH_TOKEN:-}"
if [ -z "$TOKEN" ]; then
  TOKEN="$(printf "protocol=https\nhost=github.com\n\n" | git credential fill 2>/dev/null | awk -F= '$1=="password"{print $2}' || true)"
fi
if [ -z "$TOKEN" ] && [ "$DRY_RUN" -ne 1 ]; then
  echo "ERROR: no GitHub token available (set RELEASE_GH_TOKEN or configure git credential helper)." >&2
  exit 1
fi

# 3. Read previous release manifest to inherit unchanged component version/tag
PREV_MANIFEST_JSON="$(TOKEN="$TOKEN" REPO_SLUG="$REPO_SLUG" PREV_TAG="$PREV_TAG" DRY_RUN="$DRY_RUN" python3 - <<'PY'
import json, os, re, subprocess, sys

token = os.environ.get("TOKEN", "")
repo = os.environ["REPO_SLUG"]
prev_tag = os.environ["PREV_TAG"]
dry_run = os.environ["DRY_RUN"] == "1"

def fallback():
    print(json.dumps({
        "server_version": prev_tag,
        "node_version": prev_tag,
        "server_tag": prev_tag,
        "node_tag": prev_tag,
    }))

cmd = [
    "curl", "-fsSL", "--http1.1",
    "--connect-timeout", "15",
    "--max-time", "30",
    "--retry", "3",
    "--retry-delay", "2",
    "--retry-all-errors",
    "-H", "Accept: application/vnd.github+json",
    "-H", "X-GitHub-Api-Version: 2022-11-28",
]
if token:
    cmd += ["-H", f"Authorization: Bearer {token}"]
cmd.append(f"https://api.github.com/repos/{repo}/releases/tags/{prev_tag}")

r = subprocess.run(cmd, capture_output=True, text=True)
if r.returncode != 0:
    if dry_run:
        sys.stderr.write(f"WARN: could not fetch {prev_tag} release in dry-run, falling back to tag.\n")
        fallback()
        sys.exit(0)
    sys.stderr.write(f"ERROR: failed to fetch previous release {prev_tag}: {r.stderr.strip()[:200]}\n")
    sys.exit(1)

rel = json.loads(r.stdout)
body = rel.get("body") or ""
m = re.search(r"(?s)<!--\s*cfnat-hub-manifest:\s*(\{.*?\})\s*-->", body)
if m:
    try:
        parsed = json.loads(m.group(1))
        out = {
            "server_version": parsed.get("server_version") or prev_tag,
            "node_version": parsed.get("node_version") or prev_tag,
            "server_tag": parsed.get("server_tag") or prev_tag,
            "node_tag": parsed.get("node_tag") or prev_tag,
        }
        print(json.dumps(out))
        sys.exit(0)
    except Exception:
        pass

assets = [a.get("name", "") for a in (rel.get("assets") or [])]
has_srv = any(n.startswith("cfnat-hub-server-") for n in assets)
has_node = any(n.startswith("cfnat-linux-") for n in assets)
if has_node and not has_srv:
    sys.stderr.write(f"ERROR: previous release {prev_tag} lacks manifest and has no server assets; cannot infer server_version.\n")
    sys.exit(1)
if has_srv and not has_node:
    sys.stderr.write(f"ERROR: previous release {prev_tag} lacks manifest and has no node assets; cannot infer node_version.\n")
    sys.exit(1)
fallback()
PY
)"

NEW_MANIFEST_JSON="$(PREV_MANIFEST_JSON="$PREV_MANIFEST_JSON" TAG="$TAG" SCOPE="$SCOPE" python3 - <<'PY'
import json, os

prev = json.loads(os.environ["PREV_MANIFEST_JSON"])
tag = os.environ["TAG"]
scope = os.environ["SCOPE"]

out = dict(prev)
if scope in ("server", "both"):
    out["server_version"] = tag
    out["server_tag"] = tag
if scope in ("node", "both"):
    out["node_version"] = tag
    out["node_tag"] = tag
print(json.dumps(out, separators=(",", ":")))
PY
)"

EXPECTED_ASSETS=()
if [ "$SCOPE" = "node" ] || [ "$SCOPE" = "both" ]; then
  EXPECTED_ASSETS+=(cfnat-linux-386 cfnat-linux-amd64 cfnat-linux-arm64)
fi
if [ "$SCOPE" = "server" ] || [ "$SCOPE" = "both" ]; then
  EXPECTED_ASSETS+=(cfnat-hub-server-linux-386 cfnat-hub-server-linux-amd64 cfnat-hub-server-linux-arm64)
fi
EXPECTED_ASSETS+=(SHA256SUMS)

echo "==> Previous manifest: ${PREV_MANIFEST_JSON}"
echo "==> Computed manifest: ${NEW_MANIFEST_JSON}"
echo "==> Expected assets (${#EXPECTED_ASSETS[@]}): ${EXPECTED_ASSETS[*]}"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "==> Dry run complete. No tag, build, or GitHub write performed."
  exit 0
fi

# 4. Run tests unless explicitly skipped
if [ "$SKIP_TESTS" -ne 1 ]; then
  echo "==> Running go test -race ./..."
  "$GO_BIN" test -race ./...
fi

# 5. Ensure git tag exists & push
if ! git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null; then
  echo "==> Creating annotated tag ${TAG}"
  git tag -a "$TAG" -m "${TAG} (scope: ${SCOPE})"
fi
echo "==> Pushing HEAD and tag ${TAG} to origin"
git push origin HEAD "$TAG"

# 6. Build ONLY the binaries matching --scope
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/cfnat-release-${TAG}-XXXXXX")"
trap 'rm -rf "$BUILD_DIR"' EXIT

for arch in amd64 arm64 386; do
  if [ "$SCOPE" = "node" ] || [ "$SCOPE" = "both" ]; then
    echo "==> Building cfnat-linux-${arch} (${TAG})"
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" "$GO_BIN" build -trimpath -ldflags "-s -w -X main.version=${TAG}" -o "${BUILD_DIR}/cfnat-linux-${arch}" ./cmd/cfnat
  fi
  if [ "$SCOPE" = "server" ] || [ "$SCOPE" = "both" ]; then
    echo "==> Building cfnat-hub-server-linux-${arch} (${TAG})"
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" "$GO_BIN" build -trimpath -ldflags "-s -w -X main.version=${TAG}" -o "${BUILD_DIR}/cfnat-hub-server-linux-${arch}" ./cmd/cfnat-hub-server
  fi
done

(
  cd "$BUILD_DIR"
  BIN_FILES=()
  for f in "${EXPECTED_ASSETS[@]}"; do
    [ "$f" != "SHA256SUMS" ] && BIN_FILES+=("$f")
  done
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${BIN_FILES[@]}" > SHA256SUMS
  else
    shasum -a 256 "${BIN_FILES[@]}" > SHA256SUMS
  fi
)

# 7. Create/update GitHub Release, upload assets with retries, and verify final state
RELEASE_BODY="$NOTES"
if [ -z "$RELEASE_BODY" ]; then
  RELEASE_BODY="### ${TAG} (${SCOPE})"
fi

TOKEN="$TOKEN" REPO_SLUG="$REPO_SLUG" TAG="$TAG" BUILD_DIR="$BUILD_DIR" \
NEW_MANIFEST_JSON="$NEW_MANIFEST_JSON" RELEASE_BODY="$RELEASE_BODY" \
EXPECTED_ASSETS_CSV="$(IFS=,; echo "${EXPECTED_ASSETS[*]}")" \
python3 - <<'PY'
import json, os, re, subprocess, time

token = os.environ["TOKEN"]
repo = os.environ["REPO_SLUG"]
tag = os.environ["TAG"]
build_dir = os.environ["BUILD_DIR"]
manifest_json = os.environ["NEW_MANIFEST_JSON"]
raw_body = os.environ["RELEASE_BODY"]
expected_assets = [x for x in os.environ["EXPECTED_ASSETS_CSV"].split(",") if x]

def curl_json(method, url, payload=None):
    cmd = [
        "curl", "-fsSL", "--http1.1",
        "--connect-timeout", "15",
        "--max-time", "45",
        "--retry", "4",
        "--retry-delay", "2",
        "--retry-all-errors",
        "-X", method,
        "-H", f"Authorization: Bearer {token}",
        "-H", "Accept: application/vnd.github+json",
        "-H", "X-GitHub-Api-Version: 2022-11-28",
    ]
    if payload is not None:
        cmd += ["-H", "Content-Type: application/json", "-d", json.dumps(payload)]
    cmd.append(url)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"curl {method} {url} failed: {r.stderr.strip()[:300]}")
    return json.loads(r.stdout) if r.stdout.strip() else None

clean_body = re.sub(r"(?s)<!--\s*cfnat-hub-manifest:\s*\{.*?\}\s*-->", "", raw_body).rstrip()
manifest_comment = f"<!-- cfnat-hub-manifest:{manifest_json} -->"
final_body = (clean_body + "\n\n" + manifest_comment + "\n") if clean_body else (manifest_comment + "\n")

# Check if release exists
chk = subprocess.run([
    "curl", "-sS", "--http1.1",
    "--connect-timeout", "15", "--max-time", "30",
    "-o", "/tmp/rel_chk.json", "-w", "%{http_code}",
    "-H", f"Authorization: Bearer {token}",
    "-H", "Accept: application/vnd.github+json",
    "-H", "X-GitHub-Api-Version: 2022-11-28",
    f"https://api.github.com/repos/{repo}/releases/tags/{tag}",
], capture_output=True, text=True)
http_code = chk.stdout.strip()
try:
    existing = json.load(open("/tmp/rel_chk.json"))
except Exception:
    existing = {}
finally:
    if os.path.exists("/tmp/rel_chk.json"):
        os.unlink("/tmp/rel_chk.json")

if http_code == "200" and existing.get("id"):
    rel_id = existing["id"]
    print(f"Updating existing release id={rel_id}")
    curl_json("PATCH", f"https://api.github.com/repos/{repo}/releases/{rel_id}", {"body": final_body})
else:
    rel = curl_json("POST", f"https://api.github.com/repos/{repo}/releases", {
        "tag_name": tag,
        "name": tag,
        "body": final_body,
        "draft": False,
        "prerelease": False,
    })
    rel_id = rel["id"]
    print(f"Created release id={rel_id}")

upload_base = f"https://uploads.github.com/repos/{repo}/releases/{rel_id}/assets"

# Remove any unexpected assets from an earlier partial/wrong-scope upload
cur = curl_json("GET", f"https://api.github.com/repos/{repo}/releases/{rel_id}")
for a in cur.get("assets", []):
    if a["name"] not in expected_assets:
        print(f"Deleting unexpected asset {a['name']} (id={a['id']})")
        curl_json("DELETE", f"https://api.github.com/repos/{repo}/releases/assets/{a['id']}")

for fname in expected_assets:
    fpath = os.path.join(build_dir, fname)
    fsize = os.path.getsize(fpath)
    ctype = "text/plain" if fname == "SHA256SUMS" else "application/octet-stream"
    for attempt in range(1, 6):
        cur = curl_json("GET", f"https://api.github.com/repos/{repo}/releases/{rel_id}")
        already = False
        for a in cur.get("assets", []):
            if a["name"] == fname:
                if a["size"] == fsize and a.get("state") == "uploaded":
                    print(f"SKIP {fname} ({fsize} bytes already uploaded)")
                    already = True
                    break
                print(f"Deleting partial asset {fname} (id={a['id']}, size={a['size']})")
                curl_json("DELETE", f"https://api.github.com/repos/{repo}/releases/assets/{a['id']}")
        if already:
            break
        cmd = [
            "curl", "-fsSL", "--http1.1",
            "--connect-timeout", "15",
            "--max-time", "120",
            "-X", "POST",
            "-H", f"Authorization: Bearer {token}",
            "-H", f"Content-Type: {ctype}",
            "--data-binary", f"@{fpath}",
            f"{upload_base}?name={fname}",
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode == 0:
            print(f"UPLOADED {fname} ({fsize} bytes) on attempt {attempt}")
            break
        print(f"Retry {attempt} failed for {fname}: {r.stderr.strip()[:200]}")
        time.sleep(3)
    else:
        raise RuntimeError(f"Failed to upload {fname} after 5 attempts")

# Re-fetch and strictly verify manifest + asset set
final = curl_json("GET", f"https://api.github.com/repos/{repo}/releases/{rel_id}")
got_assets = {a["name"]: (a["size"], a.get("state")) for a in final.get("assets", [])}
if set(got_assets.keys()) != set(expected_assets):
    raise RuntimeError(f"Asset mismatch: got={sorted(got_assets.keys())} want={sorted(expected_assets)}")
for name, (sz, st) in got_assets.items():
    if st != "uploaded" or sz <= 0:
        raise RuntimeError(f"Invalid asset state for {name}: size={sz} state={st}")

matches = re.findall(r"(?s)<!--\s*cfnat-hub-manifest:\s*(\{.*?\})\s*-->", final.get("body") or "")
if len(matches) != 1:
    raise RuntimeError(f"Expected 1 manifest comment in body, got {len(matches)}")
got_mf = json.loads(matches[0])
want_mf = json.loads(manifest_json)
if got_mf != want_mf:
    raise RuntimeError(f"Manifest mismatch: got={got_mf} want={want_mf}")

print(f"VERIFIED release {tag} (id={rel_id}):")
print(f"  manifest: {got_mf}")
for name in sorted(got_assets):
    print(f"  asset: {name} ({got_assets[name][0]} bytes)")
PY
