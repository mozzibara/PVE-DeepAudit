"""Private technical identifier regressions; no live commands or secrets."""
import unittest
from pve_deepaudit.guest_readonly_collector import project_os_packages, project_systemd_services
from pve_deepaudit.technical_reports import _admin_linux_detail, _entries, _label, _package_name, _services


class TechnicalIdentifierRegressionTests(unittest.TestCase):
    def test_admin_systemd_roundtrip(self):
        console = "systemd-ask-password-console.service"
        wall = "systemd-ask-password-wall.service"
        systemd = project_systemd_services({
            "service": ((f"{console} static\n{wall} static\n", "observed"),
                        (f"{console} loaded inactive dead\n{wall} loaded failed failed\n", "observed")),
            "timer": (("example.timer enabled\n", "observed"), ("example.timer loaded active waiting\n", "observed")),
        })
        self.assertEqual(systemd["status"], "observed")
        projected = _admin_linux_detail({"systemd": systemd})
        self.assertEqual(projected, {"systemd": systemd})
        self.assertEqual(_admin_linux_detail(projected), projected)
        services = _services("lxc:101", {"systemd": systemd, "docker": {}})
        self.assertEqual(services[wall]["reported_state"], "failed")
        self.assertEqual(services[console]["installed_state"], "static")

    def test_admin_debian_multiarch_roundtrip(self):
        packages = project_os_packages("deb", "libsecret-1-0:amd64\t1.2-1\tamd64\tii \tlibsecret-1-0:any\n", "observed")
        self.assertEqual(packages["status"], "observed")
        projected = _admin_linux_detail({"packages": packages})
        self.assertEqual(projected, {"packages": packages})
        self.assertEqual(_admin_linux_detail(projected), projected)
        for name in ("libsecret-1-0:amd64", "libsecret-1-0:i386", "libsecret-1-0:arm64", "libsecret-1-0:any", "libsecret-1-0:native"):
            with self.subTest(name=name):
                self.assertEqual(_package_name(name), name)

    def test_sensitive_values_and_unreviewed_units_remain_denied(self):
        for value in ("password=fixture", "token:fixture", "private-key", "credential@fixture.service", "systemd-ask-password-console@fixture.service", "systemd-ask-password-console.service/fixture"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                _entries([{"unit": value}], ("unit", "state"))
        for value in ("token:fixture", "libsecret-1-0:amd64:fixture", "libsecret-1-0:amd64/fixture", "libsecret-1-0:amd64=fixture"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                _package_name(value)
        for value in ("systemd-ask-password-console.service", "libsecret-1-0:amd64"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                _label(value)

    def test_ordinary_identifiers_unchanged(self):
        self.assertEqual(_package_name("example:amd64"), "example:amd64")
        self.assertEqual(_package_name("libsecret-1-0"), "libsecret-1-0")
        self.assertEqual(_entries([{"unit": "example.service", "state": "enabled"}], ("unit", "state")),
                         [{"unit": "example.service", "state": "enabled"}])
