"""External CI review adapter: no network or credential use in unit tests."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch, MagicMock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "native_github_review", ROOT / "tools/native_github_review.py")
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)


class ExternalReviewTests(unittest.TestCase):
    def test_fixed_read_only_https_and_strict_json(self):
        with patch.object(review, "external_only"), patch.object(
                review.http.client, "HTTPSConnection") as make:
            conn = make.return_value
            response = conn.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"ok":true}'
            self.assertEqual(review.public_get("/branches/main"), {"ok": True})
            self.assertEqual(make.call_args.args, ("api.github.com",))
            self.assertEqual(make.call_args.kwargs["timeout"], 10)
            args = conn.request.call_args.args
            self.assertEqual(args, ("GET", "/repos/mozzibara/PVE-DeepAudit/branches/main"))
            self.assertNotIn("Authorization", conn.request.call_args.kwargs["headers"])
            conn.close.assert_called_once()
            response.read.return_value = b'{"ok":true,"ok":false}'
            with self.assertRaises(ValueError):
                review.public_get("/branches/main")

    def test_refuses_other_paths_redirects_and_oversize(self):
        with patch.object(review, "external_only"), patch.object(
                review.http.client, "HTTPSConnection") as make:
            for path in ("/issues/1", "https://example.invalid", "/branches/main?x=1",
                         "/git/commits/abc", "/pulls/1/../../secrets"):
                with self.assertRaises(ValueError):
                    review.public_get(path)
            make.assert_not_called()
            response = make.return_value.getresponse.return_value
            response.status = 302
            with self.assertRaises(ValueError):
                review.public_get("/pulls/129")
            response.status = 200
            response.read.return_value = b"x" * (review.MAX_RESPONSE + 1)
            with self.assertRaises(ValueError):
                review.public_get("/pulls/129")

    def test_candidate_verdict_never_grants_installation(self):
        with patch.object(review, "verify_github_candidate", return_value=True) as verify:
            result = review.review_candidate("a" * 40, 129)
            verify.assert_called_once_with(review.public_get, "a" * 40, 129)
            self.assertEqual(result["status"], "MERGED_CI_VERIFIED")
            self.assertFalse(result["installation_authorized"])
            self.assertFalse(result["automatic_deployment_enabled"])
        with patch.object(review, "verify_github_candidate", return_value=False):
            self.assertEqual(review.review_candidate("a" * 40, 129)["status"],
                             "NOT_VERIFIED")


if __name__ == "__main__":
    unittest.main()
