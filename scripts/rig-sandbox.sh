#!/usr/bin/env bash
# rig-sandbox: a throwaway ghp instance for the scope regression rig.
#
#   make rig-sandbox ARGS="up --ref <ref> --app <app.json>"
#   make rig-sandbox ARGS=run
#   make rig-sandbox ARGS=down
#
# See docs/development/scope-regression-rig.md#rig-sandbox.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"

bin="${TMPDIR:-/tmp}"
bin="${bin%/}/ghp-rig/bin"
mkdir -p "$bin"
go build -o "$bin/rigsandbox" ./tools/rigsandbox

case "${1:-}" in
up | run | down)
	# run and down's sweep use the rig from this checkout.
	make --no-print-directory scoperig >/dev/null
	;;
esac

exec "$bin/rigsandbox" "$@"
