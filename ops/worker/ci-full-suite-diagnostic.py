"""CI-only diagnostic, never acceptance authority."""
import sys, unittest
sys.path[:0]=["/fixed/src","/fixed"]
# Prioritize the changed MVP02 tests before the rest of the diagnostic.
# The 180s diagnostic budget may expire before the historical local suite
# reaches these tests. Never substitute diagnostic output for acceptance.
def flatten(suite):
    for entry in suite:
        if isinstance(entry, unittest.TestSuite):
            yield from flatten(entry)
        else:
            yield entry

tests = list(flatten(unittest.defaultTestLoader.discover("/fixed/tests")))
tests.sort(key=lambda test: not test.id().startswith("test_mvp02_"))
suite = unittest.TestSuite(tests)
r=unittest.TextTestRunner(verbosity=2,failfast=True).run(suite)
print("COUNTS",r.testsRun,len(r.failures),len(r.errors),len(r.skipped))
for test,reason in r.skipped:
    print("SKIP",test.id(),reason)
raise SystemExit(0 if r.wasSuccessful() and not r.skipped else 2)
