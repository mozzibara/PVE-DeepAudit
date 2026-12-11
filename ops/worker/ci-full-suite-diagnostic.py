"""CI-only diagnostic, never acceptance authority."""
import sys, unittest
sys.path[:0]=["/fixed/src","/fixed"]
suite=unittest.defaultTestLoader.discover("/fixed/tests")
# The gate already failed. This diagnostic must expose the first failing
# test instead of silently rerunning a whole suite within a shorter budget.
# Its result is never substituted for the fixed-suite acceptance result.
r=unittest.TextTestRunner(verbosity=2,failfast=True).run(suite)
print("COUNTS",r.testsRun,len(r.failures),len(r.errors),len(r.skipped))
for test,reason in r.skipped:
    print("SKIP",test.id(),reason)
raise SystemExit(0 if r.wasSuccessful() and not r.skipped else 2)
