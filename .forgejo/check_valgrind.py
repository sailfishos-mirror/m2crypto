"""Reject incomplete Memcheck logs, memory errors and definite/indirect leaks."""

import re
import sys

_PREFIX = re.compile(r"^==([0-9]+)==\s?(.*)$")


def _zero_summary(text, pattern, label):
    values = re.findall(pattern, text, re.MULTILINE)
    if len(values) != 1:
        raise ValueError("missing or repeated " + label)
    if int(values[0].replace(",", "")) != 0:
        raise ValueError("Memcheck reported " + label)


def _validate_process(log):
    # A PID can occur more than once in concatenated logs. Validate every
    # heap summary separately instead of matching counts across processes.
    sections = re.split(r"^HEAP SUMMARY:\s*$", log, flags=re.MULTILINE)
    if len(sections) == 1 or "ERROR SUMMARY:" in sections[0]:
        raise ValueError("missing heap summary")
    for section in sections[1:]:
        _zero_summary(
            section,
            r"^ERROR SUMMARY:\s+([\d,]+) errors from [\d,]+ contexts"
            r"(?: \(suppressed: [\d,]+ from [\d,]+\))?\s*$",
            "errors",
        )
        freed = section.count("All heap blocks were freed -- no leaks are possible")
        leak_tables = len(re.findall(r"^LEAK SUMMARY:\s*$", section, re.MULTILINE))
        if freed == 1 and leak_tables == 0:
            # Memcheck omits LEAK SUMMARY in a completely freed heap.
            _zero_summary(
                section,
                r"^\s*in use at exit:\s+([\d,]+) bytes in [\d,]+ blocks\s*$",
                "bytes in use",
            )
        elif freed == 0 and leak_tables == 1:
            _zero_summary(
                section,
                r"^\s*definitely lost:\s+([\d,]+) bytes in [\d,]+ blocks\s*$",
                "definite leaks",
            )
            _zero_summary(
                section,
                r"^\s*indirectly lost:\s+([\d,]+) bytes in [\d,]+ blocks\s*$",
                "indirect leaks",
            )
        else:
            raise ValueError("missing or ambiguous leak summary")
        # A new run header after an old final summary is not a complete run.
        if "Memcheck," in section:
            raise ValueError("incomplete appended Memcheck run")


def validate_log(log):
    processes = {}
    for line in log.splitlines():
        match = _PREFIX.match(line)
        if match:
            processes.setdefault(match.group(1), []).append(match.group(2))
    if not processes:
        raise ValueError("missing Memcheck output")
    for pid, lines in processes.items():
        try:
            _validate_process("\n".join(lines))
        except ValueError as exc:
            raise ValueError("PID {}: {}".format(pid, exc)) from exc


def main(paths):
    if not paths:
        print("usage: check_valgrind.py LOG [LOG ...]", file=sys.stderr)
        return 1
    failed = False
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as source:
                validate_log(source.read())
        except (OSError, ValueError) as exc:
            print("{}: {}".format(path, exc), file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
