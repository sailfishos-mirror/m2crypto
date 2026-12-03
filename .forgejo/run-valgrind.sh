#!/bin/sh
# Deliberately do not use set -e: run both tasks and retain each exit status.
set -u

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
python=${PYTHON:-python3}
valgrind=${VALGRIND:-valgrind}
log_dir=${VALGRIND_LOG_DIR:-.}
mkdir -p "$log_dir" || exit 1
export PYTHONPATH=${PYTHONPATH:-src}
export PYTHONMALLOC=malloc
failed=0
: > "$log_dir/valgrind-status.txt"

run_check() {
    name=$1
    shift
    log="$log_dir/valgrind-$name.log"
    # Keep the command's own output (e.g. which test failed) for the
    # artifact as well; the job log is not always available.
    out="$log_dir/valgrind-$name.out"
    "$valgrind" --leak-check=full --num-callers=40 --show-leak-kinds=definite,indirect \
        --errors-for-leak-kinds=definite,indirect --error-exitcode=99 \
        --log-file="$log" "$@" > "$out" 2>&1
    status=$?
    cat "$out"
    printf '%s command exit: %s\n' "$name" "$status" >> "$log_dir/valgrind-status.txt"
    if [ "$status" -ne 0 ]; then
        failed=1
    fi
    "$python" "$script_dir/check_valgrind.py" "$log"
    status=$?
    printf '%s log check exit: %s\n' "$name" "$status" >> "$log_dir/valgrind-status.txt"
    if [ "$status" -ne 0 ]; then
        failed=1
    fi
}

# No legacy crypto suppressions: classify reports before suppressing them.
run_check unittest "$python" -m unittest discover -b -v tests
run_check doctest "$python" -m doctest -v src/M2Crypto/SSL/Checker.py
exit "$failed"
