#!/usr/bin/env bash
# Go lint gate for Production CI "Lint (work)": every Go module in the
# repository must be gofmt-clean and pass `go vet ./...`.
#
# Why: Rust is held to `cargo fmt --check` + clippy in Lint, but nothing
# checked the Go services, and 11 files had drifted from gofmt on main
# (audit register OPS-006). This makes Go formatting and vet part of the same
# required `Lint` check.
#
# Modules are discovered from tracked go.mod files, so a new Go module is
# covered without editing this script; finding none is an error (fail closed).
#
# Overrides for fixtures / self-test:
#   NM_GO_MODULES  — space-separated module directories relative to the repo
#                    root (default: every directory with a tracked go.mod)
#
# Usage:
#   bash scripts/lint_go_modules.sh
#   bash scripts/lint_go_modules.sh --self-test
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

discover_modules() {
  git -C "$ROOT" ls-files -- 'go.mod' '*/go.mod' | sed -E 's#/?go\.mod$##; s#^$#.#' | sort -u
}

lint_module() {
  local dir="$1"
  local unformatted rc=0

  if [[ ! -f "$dir/go.mod" ]]; then
    echo "ERROR: $dir has no go.mod" >&2
    return 2
  fi

  # gofmt -l prints files whose formatting differs; any output is a failure.
  # A parse error makes gofmt exit non-zero with empty stdout: fail on that too.
  if ! unformatted="$(cd "$dir" && gofmt -l .)"; then
    echo "  gofmt   FAIL"
    echo "FAIL: gofmt could not process $dir (syntax error?)" >&2
    rc=1
  elif [[ -n "$unformatted" ]]; then
    echo "  gofmt   FAIL"
    while IFS= read -r f; do
      [[ -n "$f" ]] && echo "FAIL: $dir/$f is not gofmt-formatted (fix: gofmt -w $dir/$f)" >&2
    done <<<"$unformatted"
    rc=1
  else
    echo "  gofmt   ok"
  fi

  if (cd "$dir" && go vet ./...); then
    echo "  go vet  ok"
  else
    echo "FAIL: go vet ./... reported problems in $dir" >&2
    rc=1
  fi
  return "$rc"
}

lint_modules() {
  local base="$1"
  shift
  local fail=0 count=0 m
  for m in "$@"; do
    echo "== Go module: $m"
    count=$((count + 1))
    lint_module "$base/$m" || fail=1
  done
  if (( count == 0 )); then
    echo "ERROR: found zero Go modules — discovery broken?" >&2
    return 2
  fi
  if (( fail != 0 )); then
    echo "Go lint FAILED" >&2
    return 1
  fi
  echo "OK: ${count} Go module(s) gofmt-clean and go vet-clean"
}

run_self_test() {
  # Not `local`: the EXIT trap must still see this path under `set -u`.
  SELFTEST_TMP="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf \"$SELFTEST_TMP\"" EXIT
  local out rc

  mkdir -p "$SELFTEST_TMP/good" "$SELFTEST_TMP/badfmt" "$SELFTEST_TMP/badvet"
  for d in good badfmt badvet; do
    printf 'module example.com/%s\n\ngo 1.22\n' "$d" >"$SELFTEST_TMP/$d/go.mod"
  done
  printf 'package good\n\n// Answer returns 42.\nfunc Answer() int { return 42 }\n' >"$SELFTEST_TMP/good/good.go"
  # Misformatted: missing spaces around the operator and a stray blank line.
  printf 'package badfmt\n\nfunc Sum(a, b int) int {\n\n\treturn a+ b\n}\n' >"$SELFTEST_TMP/badfmt/badfmt.go"
  # gofmt-clean but wrong: Printf verb %%d with a string argument.
  printf 'package badvet\n\nimport "fmt"\n\n// Show prints s.\nfunc Show(s string) { fmt.Printf("%%d\\n", s) }\n' >"$SELFTEST_TMP/badvet/badvet.go"

  echo "== self-test (a): clean module must PASS =="
  if ! lint_modules "$SELFTEST_TMP" good; then
    echo "SELF-TEST FAIL: expected clean module to pass" >&2
    return 1
  fi

  echo "== self-test (b): unformatted file must FAIL with a gofmt message =="
  rc=0; out="$(lint_modules "$SELFTEST_TMP" badfmt 2>&1)" || rc=$?
  echo "$out"
  if [[ "$rc" -eq 0 ]] || ! grep -qF 'badfmt.go is not gofmt-formatted' <<<"$out"; then
    echo "SELF-TEST FAIL: expected gofmt failure naming badfmt.go" >&2
    return 1
  fi

  echo "== self-test (c): go vet problem must FAIL =="
  rc=0; out="$(lint_modules "$SELFTEST_TMP" badvet 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]] || ! grep -qF 'go vet ./... reported problems' <<<"$out"; then
    echo "$out"
    echo "SELF-TEST FAIL: expected go vet failure for badvet" >&2
    return 1
  fi
  # The expected diagnostic ("badvet.go:<line>:<col>: fmt.Printf format ...")
  # is printed only when the assertion above fails. On success it is withheld:
  # the Go problem matcher registered by actions/setup-go would otherwise turn
  # it into an error annotation on a green CI run (audit register OPS-009).
  echo "  go vet rejected the badvet fixture as expected (rc=${rc})"

  echo "== self-test (d): no modules must FAIL closed =="
  rc=0; out="$(lint_modules "$SELFTEST_TMP" 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]] || ! grep -qF 'found zero Go modules' <<<"$out"; then
    echo "SELF-TEST FAIL: expected an error when no module is found" >&2
    return 1
  fi

  echo "OK: self-test passed (clean green; gofmt drift, vet problem and empty discovery red)"
  trap - EXIT
  rm -rf "$SELFTEST_TMP"
  unset SELFTEST_TMP
  return 0
}

main() {
  if [[ "${1:-}" == "--self-test" ]]; then
    run_self_test
    return $?
  fi
  local modules
  if [[ -n "${NM_GO_MODULES:-}" ]]; then
    modules="$NM_GO_MODULES"
  else
    modules="$(discover_modules | tr '\n' ' ')"
  fi
  # shellcheck disable=SC2086 # intentional word splitting of the module list
  lint_modules "$ROOT" $modules
}

main "$@"
