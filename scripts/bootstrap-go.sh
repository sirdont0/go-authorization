#!/bin/sh
set -eu
VERSION=1.27.5
case "$(uname -s)" in
  Darwin) GOOS=darwin ;;
  Linux) GOOS=linux ;;
  *) echo "Unsupported OS: $(uname -s). Install Go $VERSION from https://go.dev/dl/ and set AUTH_GO_HOME." >&2; exit 2 ;;
esac
case "$(uname -m)" in
  arm64|aarch64) GOARCH=arm64 ;;
  x86_64|amd64) GOARCH=amd64 ;;
  *) echo "Unsupported architecture: $(uname -m). Install Go $VERSION manually." >&2; exit 2 ;;
esac
if [ -n "${XDG_CACHE_HOME:-}" ]; then
  CACHE_ROOT="$XDG_CACHE_HOME/routeforge/toolchains"
elif [ "$GOOS" = "darwin" ]; then
  CACHE_ROOT="$HOME/Library/Caches/routeforge/toolchains"
else
  CACHE_ROOT="$HOME/.cache/routeforge/toolchains"
fi
DEST="$CACHE_ROOT/go$VERSION"
ARCHIVE="$CACHE_ROOT/go$VERSION.$GOOS-$GOARCH.tar.gz"
if [ -x "$DEST/bin/go" ]; then
  actual=$("$DEST/bin/go" version | awk '{print $3}')
  [ "$actual" = "go$VERSION" ] || { echo "Unexpected toolchain at $DEST: $actual" >&2; exit 2; }
  echo "Pinned toolchain already installed: $actual"
  exit 0
fi
if [ -e "$DEST" ]; then
  echo "Refusing to overwrite incomplete toolchain directory: $DEST" >&2
  exit 2
fi
mkdir -p "$CACHE_ROOT"
read -r FILENAME SHA256 <<EOF
$(python3 - "$VERSION" "$GOOS" "$GOARCH" <<'PY'
import json, sys, urllib.request
version, goos, goarch = sys.argv[1:]
url = 'https://go.dev/dl/?mode=json&include=all'
with urllib.request.urlopen(url, timeout=30) as response:
    releases = json.load(response)
for release in releases:
    if release.get('version') == 'go' + version:
        for item in release.get('files', []):
            if item.get('os') == goos and item.get('arch') == goarch and item.get('kind') == 'archive':
                print(item['filename'], item['sha256'])
                raise SystemExit(0)
raise SystemExit(f'No official archive for go{version} {goos}/{goarch}')
PY
)
EOF
if [ ! -e "$ARCHIVE" ]; then
  curl --fail --location --silent --show-error "https://go.dev/dl/$FILENAME" --output "$ARCHIVE"
fi
python3 - "$ARCHIVE" "$SHA256" <<'PY'
import hashlib, pathlib, sys
path = pathlib.Path(sys.argv[1])
expected = sys.argv[2]
h = hashlib.sha256()
with path.open('rb') as stream:
    for block in iter(lambda: stream.read(1024 * 1024), b''):
        h.update(block)
actual = h.hexdigest()
if actual != expected:
    raise SystemExit(f'SHA256 mismatch for {path}: {actual}')
print(f'SHA256 verified: {actual}')
PY
mkdir -p "$DEST"
tar -xzf "$ARCHIVE" -C "$DEST" --strip-components=1
actual=$("$DEST/bin/go" version | awk '{print $3}')
[ "$actual" = "go$VERSION" ] || { echo "Unexpected installed toolchain: $actual" >&2; exit 2; }
echo "Installed pinned toolchain: $actual ($GOOS/$GOARCH)"
