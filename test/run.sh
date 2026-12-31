#!/bin/bash
# Run the GnuGk test harness (needs root for the network namespaces).
#
#   test/run.sh                      all tests
#   test/run.sh -n 16                all tests, 16 in parallel (needs pytest-xdist)
#   test/run.sh -k "h46018 and md5"  a subset, any pytest options work
#
# Results (traces, pcap, CDRs, endpoint JSON) end up in test/results/<test name>/
set -euo pipefail
cd "$(dirname "$0")"
if ! command -v pytest > /dev/null; then
	echo "pytest is missing ('pip install pytest' or 'apt install python3-pytest')" >&2
	exit 2
fi
for arg in "$@"; do
	case "$arg" in
	-n*|--numprocesses*)
		# ask pytest itself, it may use another Python than the default one
		if [[ "$(pytest --help 2> /dev/null)" != *--numprocesses* ]]; then
			echo "pytest-xdist is missing, it's needed to run tests in parallel with -n" >&2
			echo "('apt install python3-pytest-xdist' or, as root, 'pip install pytest-xdist'; or run without -n)" >&2
			exit 2
		fi
		break
		;;
	esac
done
exec pytest "$@"
