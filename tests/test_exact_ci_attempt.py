"""Exact GitHub CI attempt checks; synthetic API observations only."""
import unittest
from unittest.mock import patch
from ops.worker import pipeline

SHA = "a" * 40
RUN_ID = 123

def run(attempt=1):
    return {"id": RUN_ID, "run_attempt": attempt, "head_sha": SHA,
            "head_branch": "main", "event": "push", "status": "completed",
            "conclusion": "success", "path": ".github/workflows/tests.yml"}

def jobs(run_id=RUN_ID):
    return [{"id": i + 10, "run_id": run_id, "head_sha": SHA,
             "name": name, "status": "completed", "conclusion": "success",
             "steps": [{"name": step, "status": "completed",
                        "conclusion": "success"} for step in pipeline.STEPS]}
            for i, name in enumerate(pipeline.JOBS)]

class ExactAttemptTests(unittest.TestCase):
    def observe(self, *, second_attempt=1, job_run=RUN_ID):
        reads = []
        def api(path, token=None):
            reads.append(path)
            if path == "/branches/main":
                return {"commit": {"sha": SHA}}
            if path.startswith("/actions/runs?"):
                attempt = second_attempt if sum(p.startswith("/actions/runs?") for p in reads) > 1 else 1
                return {"total_count": 1, "workflow_runs": [run(attempt)]}
            if path.endswith("/jobs?per_page=100"):
                return {"total_count": 2, "jobs": jobs(job_run)}
            raise AssertionError(path)
        with patch.object(pipeline, "_api", side_effect=api):
            result = pipeline.observe_ci(SHA)
        return result, reads

    def test_exact_attempt_endpoint_and_second_run_observation(self):
        result, reads = self.observe()
        self.assertEqual(result["security"], "success")
        self.assertIn("/actions/runs/123/attempts/1/jobs?per_page=100", reads)
        self.assertEqual(sum(p.startswith("/actions/runs?") for p in reads), 2)

    def test_rerun_during_observation_denied(self):
        with self.assertRaises(ValueError):
            self.observe(second_attempt=2)

    def test_jobs_from_different_run_denied(self):
        with self.assertRaises(ValueError):
            self.observe(job_run=999)

    def test_observation_preserves_exact_attempt_and_job_identity(self):
        result, _ = self.observe()
        self.assertEqual(result["head_sha"], SHA)
        self.assertEqual(result["run_id"], RUN_ID)
        self.assertEqual(result["run_attempt"], 1)
        self.assertEqual(result["job_ids"], dict(zip(pipeline.JOBS, (10, 11))))

    def test_http_error_classified_without_response_body_or_credentials(self):
        import io
        from urllib.error import HTTPError
        from unittest.mock import Mock
        opener = Mock()
        opener.open.side_effect = HTTPError("https://example.invalid/SECRET", 403,
            "SECRET", {"X-RateLimit-Remaining":"0"}, io.BytesIO(b"SECRET"))
        with patch.object(pipeline.urllib.request, "build_opener", return_value=opener):
            with self.assertRaisesRegex(ValueError, "^GitHub verification unavailable: RATE_LIMIT$"):
                pipeline._api("/branches/main", "a"*40)

    def test_auth_failure_not_retried_anonymously(self):
        import io
        from urllib.error import HTTPError
        from unittest.mock import Mock
        opener = Mock()
        opener.open.side_effect = HTTPError("https://example.invalid", 401,
            "SECRET", {}, io.BytesIO(b"SECRET"))
        with patch.object(pipeline.urllib.request, "build_opener", return_value=opener):
            with self.assertRaisesRegex(ValueError, "^GitHub verification unavailable: AUTH_DENIED$"):
                pipeline._api("/branches/main", "a"*40)
        self.assertEqual(opener.open.call_count, 1)

    def test_stateless_ghs_credential_is_accepted_without_inspection(self):
        import json
        from unittest.mock import MagicMock
        # Invented strings only; never decode or validate JWT contents.
        token = "ghs_12345_" + "a"*80 + "." + "b"*350 + "." + "c"*90
        opener = MagicMock()
        opener.open.return_value.__enter__.return_value.read.return_value = b'{"commit":{"sha":"a"}}'
        with patch.object(pipeline.urllib.request, "build_opener", return_value=opener):
            self.assertEqual(pipeline._api("/branches/main",token),{"commit":{"sha":"a"}})
            request=opener.open.call_args.args[0]
            self.assertEqual(request.get_header("Authorization"),"Bearer "+token)

    def test_credential_header_injection_denied_without_network(self):
        for token in ("a"*40+"\r\nX-Header:bad","a"*40+" ", "a"*8193):
            with patch.object(pipeline.urllib.request, "build_opener") as opener:
                with self.assertRaises(ValueError):
                    pipeline._api("/branches/main",token)
                opener.assert_not_called()

    def test_opaque_credential_envelope_and_file_transport(self):
        from ops.worker import credentials
        token="ghs_12345_"+"a"*80+"."+"b"*350+"."+"c"*90
        for ending in (b"",b"\n",b"\r\n"):
            self.assertEqual(credentials.parse(token.encode("ascii")+ending),token)
        for raw in (b" "+token.encode(), token.encode()+b"\n\n",token.encode()+b"\x00",b"a"*8193,b"\xff"):
            with self.assertRaises(ValueError):
                credentials.parse(raw)
