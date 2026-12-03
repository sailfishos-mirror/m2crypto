"""The diagnostic gate must fail for errors, failed commands or missing logs."""

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile

from tests import unittest

spec = importlib.util.spec_from_file_location(
    "valgrind_gate", ".forgejo/check_valgrind.py"
)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

# This is the clean no-allocation form emitted by Memcheck 3.27.1.
ALL_FREED_LOG = """==2== Memcheck, a memory error detector
==2== Command: /bin/true
==2== HEAP SUMMARY:
==2==     in use at exit: 0 bytes in 0 blocks
==2==   total heap usage: 0 allocs, 0 frees, 0 bytes allocated
==2== All heap blocks were freed -- no leaks are possible
==2== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
"""

CLEAN_LOG = """==1== HEAP SUMMARY:
==1== LEAK SUMMARY:
==1==    definitely lost: 0 bytes in 0 blocks
==1==    indirectly lost: 0 bytes in 0 blocks
==1== ERROR SUMMARY: 0 errors from 0 contexts
"""


class ValgrindLogTests(unittest.TestCase):
    def test_clean_log(self):
        gate.validate_log(CLEAN_LOG)

    def test_all_heap_blocks_freed(self):
        gate.validate_log(ALL_FREED_LOG)
        gate.validate_log(CLEAN_LOG + ALL_FREED_LOG)

    def test_invalid_freed_summaries(self):
        for bad in (
            ALL_FREED_LOG.replace("0 errors", "1 errors"),
            ALL_FREED_LOG.replace("in use at exit: 0", "in use at exit: 4"),
            ALL_FREED_LOG.split("ERROR SUMMARY:")[0],
            ALL_FREED_LOG.replace(
                "All heap blocks were freed -- no leaks are possible", ""
            ),
        ):
            with self.assertRaises(ValueError):
                gate.validate_log(bad)

    def test_errors_and_leaks(self):
        for bad in (
            CLEAN_LOG.replace("0 errors", "1 errors"),
            CLEAN_LOG.replace("definitely lost: 0", "definitely lost: 1,024"),
            CLEAN_LOG.replace("indirectly lost: 0", "indirectly lost: 64"),
        ):
            with self.assertRaises(ValueError):
                gate.validate_log(bad)

    def test_missing_and_partial_summaries(self):
        for bad in (
            "",
            "Memcheck",
            CLEAN_LOG.split("ERROR SUMMARY:")[0],
            "ERROR SUMMARY: 0 errors",
            CLEAN_LOG.replace("0 errors from 0 contexts", "0 errors"),
            CLEAN_LOG.replace("0 bytes in 0 blocks", "0 bytes"),
            ALL_FREED_LOG.replace("0 bytes in 0 blocks", "0 bytes"),
        ):
            with self.assertRaises(ValueError):
                gate.validate_log(bad)

    def test_every_process_summary_is_checked(self):
        gate.validate_log(CLEAN_LOG + CLEAN_LOG)
        with self.assertRaises(ValueError):
            gate.validate_log(CLEAN_LOG + CLEAN_LOG.replace("0 errors", "2 errors"))

    def test_incomplete_process_cannot_borrow_another_summary(self):
        for bad in (
            CLEAN_LOG + "==2== Memcheck, a memory error detector\n",
            CLEAN_LOG.replace("==1== LEAK SUMMARY:", "==2== LEAK SUMMARY:"),
            CLEAN_LOG.replace("==1== ERROR SUMMARY:", "==2== ERROR SUMMARY:"),
            CLEAN_LOG + ALL_FREED_LOG.split("ERROR SUMMARY:")[0],
            CLEAN_LOG + "==1== Memcheck, a memory error detector\n",
        ):
            with self.assertRaises(ValueError):
                gate.validate_log(bad)

    def test_missing_log_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(gate.main([os.path.join(directory, "missing.log")]), 1)


@unittest.skipUnless(shutil.which("sh"), "requires a POSIX shell")
class ValgrindRunnerTests(unittest.TestCase):
    def run_fake(
        self,
        unittest_exit=0,
        doctest_exit=0,
        missing=False,
        bad_log=False,
        all_freed=False,
    ):
        with tempfile.TemporaryDirectory() as directory:
            fake = os.path.join(directory, "valgrind")
            with open(fake, "w", encoding="utf-8") as out:
                out.write("#!{}\n".format(sys.executable))
                out.write("import sys\n")
                out.write(
                    "path = next(a.split('=', 1)[1] for a in sys.argv if a.startswith('--log-file='))\n"
                )
                if not missing:
                    log = (
                        CLEAN_LOG.replace("0 errors", "1 errors")
                        if bad_log
                        else ALL_FREED_LOG if all_freed else CLEAN_LOG
                    )
                    out.write("open(path, 'w').write({!r})\n".format(log))
                out.write("sys.stderr.write('FAIL: test_from_' + path[-12:] + '\\n')\n")
                out.write(
                    "sys.exit({} if 'unittest' in path else {})\n".format(
                        unittest_exit, doctest_exit
                    )
                )
            os.chmod(fake, 0o700)
            env = dict(os.environ)
            env.update(VALGRIND=fake, PYTHON=sys.executable, VALGRIND_LOG_DIR=directory)
            child = subprocess.run(
                ["sh", ".forgejo/run-valgrind.sh"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                timeout=10,
            )
            with open(os.path.join(directory, "valgrind-status.txt")) as source:
                status = source.read()
            # The command output is kept for the artifact and still shown.
            for name in ("unittest", "doctest"):
                with open(os.path.join(directory, "valgrind-%s.out" % name)) as source:
                    output = source.read()
                self.assertIn("FAIL: test_from_", output)
                self.assertIn(output, child.stdout)
            self.assertIn("unittest command exit: {}".format(unittest_exit), status)
            self.assertIn("doctest command exit: {}".format(doctest_exit), status)
            return child.returncode

    def test_clean_commands(self):
        self.assertEqual(self.run_fake(), 0)

    def test_all_freed_commands(self):
        self.assertEqual(self.run_fake(all_freed=True), 0)

    def test_each_command_failure_is_retained(self):
        for first, second in ((3, 0), (99, 0), (0, 3), (0, 99)):
            self.assertNotEqual(self.run_fake(first, second), 0)

    def test_missing_logs_fail(self):
        self.assertNotEqual(self.run_fake(missing=True), 0)

    def test_errors_fail_even_if_command_status_is_zero(self):
        self.assertNotEqual(self.run_fake(bad_log=True), 0)

    @unittest.skipUnless(
        shutil.which("valgrind") and shutil.which("cc"),
        "requires Valgrind and a C compiler",
    )
    def test_native_clean_and_failing_controls(self):
        with tempfile.TemporaryDirectory() as directory:
            source = os.path.join(directory, "control.c")
            binary = os.path.join(directory, "control")
            log = os.path.join(directory, "control.log")
            with open(source, "w") as out:
                out.write(
                    "#include <stdlib.h>\nint main(void) { char *p = malloc(1); free(p); *(volatile char *)p = 0; return 0; }\n"
                )
            subprocess.check_call(["cc", "-O0", "-g", source, "-o", binary])
            child = subprocess.run(
                [
                    "valgrind",
                    "--error-exitcode=99",
                    "--leak-check=full",
                    "--errors-for-leak-kinds=definite,indirect",
                    "--log-file=" + log,
                    binary,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=20,
            )
            self.assertEqual(child.returncode, 99)
            with open(log) as result:
                with self.assertRaises(ValueError):
                    gate.validate_log(result.read())
            # A genuinely clean native process must also be accepted.
            with open(source, "w") as out:
                out.write("int main(void) { return 0; }\n")
            subprocess.check_call(["cc", "-O0", "-g", source, "-o", binary])
            child = subprocess.run(
                [
                    "valgrind",
                    "--error-exitcode=99",
                    "--leak-check=full",
                    "--log-file=" + log,
                    binary,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=20,
            )
            self.assertEqual(child.returncode, 0)
            with open(log) as result:
                gate.validate_log(result.read())
