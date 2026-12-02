"""CI-only diagnostic, never acceptance authority."""
import sys, unittest
sys.path[:0]=["/fixed/src","/fixed"]
suite=unittest.defaultTestLoader.discover("/fixed/tests")
r=unittest.TextTestRunner(verbosity=0).run(suite)
print("COUNTS",r.testsRun,len(r.failures),len(r.errors),len(r.skipped))
for test,reason in r.skipped:
    print("SKIP",test.id(),reason)
raise SystemExit(0 if r.wasSuccessful() and not r.skipped else 2)
