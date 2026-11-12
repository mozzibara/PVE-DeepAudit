"""edymol/Trove Docker projection: never persist arbitrary labels, tri-state errors."""
import json
import unittest
from pve_deepaudit.command import _safe_docker_response
from pve_deepaudit.docker_inventory import docker_inventory


class DockerMinimizationTests(unittest.TestCase):
    def test_compose_hashed_only_and_arbitrary_label_secret_removed(self):
        source = {"ID": "d" * 12, "Names": "web", "Image": "nginx:stable",
                  "State": "running", "Status": "Up 2 hours (healthy)",
                  "Labels": "SECRET_PASSWORD=dont-copy-this,com.docker.compose.project=customer,"
                            "com.docker.compose.service=web"}
        safe = _safe_docker_response(json.dumps(source))
        self.assertNotIn("customer", safe)
        self.assertNotIn("dont-copy-this", safe)
        projected = json.loads(safe)
        self.assertEqual(len(projected["ComposeProjectHash"]), 16)
        data = docker_inventory({"host-docker": {
            "id": "0001", "status": "ok", "truncated": False, "_stdout": safe}})
        self.assertEqual(data["containers"][0]["health"], "healthy")
        self.assertEqual(data["containers"][0]["compose_service_hash"],
                         projected["ComposeServiceHash"])

    def test_malformed_docker_and_missing_binary_are_not_healthy(self):
        self.assertIsNone(_safe_docker_response('{"Labels":"secret"}'))
        inv = docker_inventory({"host-docker": {
            "id": "0012", "status": "unavailable", "truncated": False,
            "_stdout": "", "_stderr": "not found"}})
        self.assertEqual(inv["sources"][0]["reason"], "binary-unavailable")
        self.assertEqual(inv["sources"][0]["status"], "unavailable")

if __name__ == "__main__":
    unittest.main()
