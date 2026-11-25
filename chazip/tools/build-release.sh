#!/usr/bin/env bash
# Full Zzip release pipeline. Run from anywhere:
#
#   VERSION=1.4.0 OUT=/home/claude/out \
#   KEY=/path/to/update-private-key.txt NOTES=/path/notes.txt \
#   PREV=/home/claude/out/zzip-updates-1.3.1/latest.json \
#   tools/build-release.sh
#
# Environment:
#   VERSION    release version (default: from license.go). Must match license.go
#              and installer/zzip.nsi; this script never changes the version.
#   OUT        output folder (default /tmp/zzip-release-$VERSION)
#   KEY        path of the update signing key. Only the PATH is passed on to
#              tools/release: this script never reads or prints the key.
#   NOTES      text file with the update notes shown to users
#   PREV       currently published latest.json (optional; the new version must be newer)
#   SKIP_SIGN  =1 skips the signed update package (KEY/NOTES/PREV not needed)
#   SKIP_TESTS =1 skips go vet / go test (not for real releases)
#   RESIGN_ONLY=1 only re-signs PREV (the published latest.json) with today's date and
#              a new 60-day expiry into $OUT/latest.json (needs KEY and PREV), then stops.
#
# latest.json EXPIRES 60 days after it is signed (core.UpdateWindow): clients refuse an
# expired manifest and report "stale updates". Publish a release, or re-sign with
#   RESIGN_ONLY=1 KEY=... PREV=.../latest.json OUT=... tools/build-release.sh
# (= go run ./tools/release -resign ...), AT LEAST every 60 days, and upload only the
# new latest.json. Never re-publish an older latest.json: clients refuse a date older
# than one they have seen.
#
# Steps:
#   1. go vet (linux + windows) and go test ./...
#   2. Windows build -> installer/Zzip.exe (checks the version marker)
#   3. ΔΙΑΒΑΣΕ_ΜΕ.txt -> installer/readme.txt, ΑΛΛΑΓΕΣ.txt -> installer/changes.txt
#   4. packext: Zzip-Extension-<ver>.zip (Web Store, no key) and
#      Zzip-Extension-<ver>-unpacked.zip; checks manifest version and permissions
#   5. makensis -> Zzip-Setup-<ver>.exe (installs extension\ too)
#   6. Zzip-Portable-<ver>.zip: Zzip-<ver>/ with Zzip.exe, texts, ΑΔΕΙΕΣ_ΤΡΙΤΩΝ.txt,
#      extension/, Zzip-source-<ver>.zip (source without *.exe)
#   7. tools/release -> zzip-updates-<ver>/ (Zzip-<ver>.exe + signed latest.json),
#      zipped as Zzip-update-<ver>-for-Supabase.zip
#   8. DEPS-<ver>.txt: `go version` and the state of every ../deps/* tree (the go.mod
#      replace targets): its git HEAD (and a content hash if it has local changes), or
#      for a tree that is not a git repository a sha256 over all its files (sorted
#      paths), so the dependencies of a release can be checked later
#   9. SHA256SUMS-<ver>.txt (includes DEPS-<ver>.txt)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# makensis (Linux, 3.09) crashes on non-ASCII file names under the POSIX locale
export LC_ALL=C.UTF-8
export PATH=/tmp/go127/bin:$PATH GOFLAGS=-mod=mod GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local

die() { echo "build-release: $*" >&2; exit 1; }
step() { echo; echo "== $*"; }

CODE_VERSION="$(sed -n 's/^const versionTag = "ZZIP-VERSION:\(.*\);"$/\1/p' license.go)"
NSI_VERSION="$(sed -n 's/^!define VERSION "\(.*\)"$/\1/p' installer/zzip.nsi)"
VERSION="${VERSION:-$CODE_VERSION}"
[ -n "$VERSION" ] || die "cannot find the version in license.go"
[ "$VERSION" = "$CODE_VERSION" ] || die "VERSION=$VERSION but license.go says $CODE_VERSION"
[ "$VERSION" = "$NSI_VERSION" ] || die "VERSION=$VERSION but installer/zzip.nsi says $NSI_VERSION"
OUT="${OUT:-/tmp/zzip-release-$VERSION}"
SKIP_SIGN="${SKIP_SIGN:-0}"
EXT_ID=heeohnemmnpemfpkhfnielnppiimhmgd

if [ "${RESIGN_ONLY:-0}" = 1 ]; then
	[ -n "${KEY:-}" ] && [ -f "$KEY" ] || die "RESIGN_ONLY needs KEY (path of the signing key)"
	[ -n "${PREV:-}" ] && [ -f "$PREV" ] || die "RESIGN_ONLY needs PREV (the published latest.json)"
	mkdir -p "$OUT"
	go run ./tools/release -resign -prev "$PREV" -key "$KEY" -out "$OUT"
	exit 0
fi

if [ "$SKIP_SIGN" != 1 ]; then
	[ -n "${KEY:-}" ] || die "KEY (path of the signing key) is required, or set SKIP_SIGN=1"
	[ -f "$KEY" ] || die "KEY file not found"
	[ -n "${NOTES:-}" ] && [ -f "$NOTES" ] || die "NOTES (update notes file) is required"
	[ -z "${PREV:-}" ] || [ -f "$PREV" ] || die "PREV $PREV not found"
fi
for t in go makensis zip sha256sum; do command -v "$t" >/dev/null || die "$t not found"; done

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
case "$OUT/" in "$ROOT"/*) die "OUT must be outside $ROOT (it would end up in the source zip)";; esac
echo "Zzip $VERSION -> $OUT"

if [ "${SKIP_TESTS:-0}" != 1 ]; then
	step "1. go vet + uicheck + go test"
	go vet ./...
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
	# uicheck: a layout call reachable from a SizeChanged handler with no reentrancy
	# guard (the flicker of 2.6.1, the stack overflow of 2.6.0). Hard failure, except
	# for the sites in UICHECK_WARN, which are known and not fixed yet:
	#   ui_windows.go:relayout  uiPanel.relayout, guarded only by onResize' «nothing
	#                           changed» short-circuit — give it a latch as well.
	UICHECK_WARN="${UICHECK_WARN:-ui_windows.go:relayout}"
	go run ./tools/uicheck -warn "$UICHECK_WARN" . core
	go test ./...
else
	step "1. tests SKIPPED (SKIP_TESTS=1)"
fi

step "2. Windows build -> installer/Zzip.exe"
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-H windowsgui -s -w" -o installer/Zzip.exe .
grep -q -a "ZZIP-VERSION:$VERSION;" installer/Zzip.exe || die "installer/Zzip.exe has no version marker for $VERSION"
ls -l installer/Zzip.exe

step "3. texts -> installer/"
cp ΔΙΑΒΑΣΕ_ΜΕ.txt installer/readme.txt
cp ΑΛΛΑΓΕΣ.txt installer/changes.txt

step "4. browser extension packages"
[ -f extension/manifest.json ] || die "extension/manifest.json missing"
go run ./tools/packext -src extension -version "$VERSION" -out "$OUT" -expect-id "$EXT_ID"

step "5. installer"
rm -f "installer/Zzip-Setup-$VERSION.exe"
(cd installer && makensis -V2 -WX zzip.nsi)
mv "installer/Zzip-Setup-$VERSION.exe" "$OUT/"
ls -l "$OUT/Zzip-Setup-$VERSION.exe"

step "6. portable zip"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
P="$STAGE/Zzip-$VERSION"
mkdir -p "$P"
cp installer/Zzip.exe "$P/Zzip.exe"
cp ΔΙΑΒΑΣΕ_ΜΕ.txt ΑΛΛΑΓΕΣ.txt "$P/"
cp installer/third-party.txt "$P/ΑΔΕΙΕΣ_ΤΡΙΤΩΝ.txt"
cp -r extension "$P/extension"
rm -f "$P/extension/KEY.txt"                       # not needed: the key is in manifest.json
find "$P/extension" -name '.*' -prune -exec rm -rf {} +
(cd "$(dirname "$ROOT")" && zip -q -r -X "$P/Zzip-source-$VERSION.zip" "$(basename "$ROOT")" \
	-x '*.exe' '*/.*' '*/.*/*')
rm -f "$OUT/Zzip-Portable-$VERSION.zip"
(cd "$STAGE" && zip -q -r -X "$OUT/Zzip-Portable-$VERSION.zip" "Zzip-$VERSION")
unzip -l "$OUT/Zzip-Portable-$VERSION.zip" | tail -1

step "7. signed update package"
UPD_ZIP="Zzip-update-$VERSION-for-Supabase.zip"
if [ "$SKIP_SIGN" = 1 ]; then
	echo "SKIPPED (SKIP_SIGN=1)"
	rm -f "$OUT/$UPD_ZIP"
else
	rm -rf "$OUT/zzip-updates-$VERSION" "$OUT/$UPD_ZIP"
	go run ./tools/release -version "$VERSION" -exe installer/Zzip.exe -notes "$NOTES" \
		-key "$KEY" -out "$OUT/zzip-updates-$VERSION" ${PREV:+-prev "$PREV"}
	(cd "$OUT/zzip-updates-$VERSION" && zip -q -X "$OUT/$UPD_ZIP" "Zzip-$VERSION.exe" latest.json)
fi

step "8. DEPS-$VERSION.txt"
# tree_sha DIR: sha256 over every file of DIR (sorted paths, "<sha256>  ./path" lines;
# symbolic links as "link ./path -> target"), .git left out. Deterministic.
tree_sha() {
	(
		cd "$1"
		{
			find . -path ./.git -prune -o -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum --
			find . -path ./.git -prune -o -type l -printf 'link %p -> %l\n' | LC_ALL=C sort
		} | sha256sum | cut -d' ' -f1
	)
}
DEPS_DIR="$(cd "$ROOT/.." && pwd)/deps"
[ -d "$DEPS_DIR" ] || die "$DEPS_DIR not found"
{
	echo "# Zzip $VERSION: Go toolchain and dependency trees ($DEPS_DIR, go.mod replace)"
	echo "go: $(go version)"
	for d in "$DEPS_DIR"/*/; do
		d="${d%/}"
		name="$(basename "$d")"
		top="$(git -C "$d" rev-parse --show-toplevel 2>/dev/null || true)"
		if [ -n "$top" ] && [ "$(cd "$top" && pwd -P)" = "$(cd "$d" && pwd -P)" ]; then
			line="$name: git $(git -C "$d" rev-parse HEAD)"
			if [ -n "$(git -C "$d" status --porcelain 2>/dev/null)" ]; then
				line="$line +local-changes sha256-tree $(tree_sha "$d")"
			fi
			echo "$line"
		else
			echo "$name: sha256-tree $(tree_sha "$d")"
		fi
	done
} > "$OUT/DEPS-$VERSION.txt"
cat "$OUT/DEPS-$VERSION.txt"

step "9. SHA256SUMS-$VERSION.txt"
(
	cd "$OUT"
	files=("Zzip-Setup-$VERSION.exe" "Zzip-Portable-$VERSION.zip")
	[ -f "$UPD_ZIP" ] && files+=("$UPD_ZIP")
	files+=("Zzip-Extension-$VERSION.zip" "Zzip-Extension-$VERSION-unpacked.zip" "DEPS-$VERSION.txt")
	sha256sum "${files[@]}" > "SHA256SUMS-$VERSION.txt"
	cat "SHA256SUMS-$VERSION.txt"
)
echo
echo "done: $OUT"
