"""Security extensions: fixed read policy, no inferred WAN exposure.

Regression fixtures adapt ProxGuard's pveproxy, SSH, and missing-input
examples without executing any upstream remediation scripts.
"""
import unittest

from pve_deepaudit.command import allowed, _safe_proxy_excerpt
from pve_deepaudit.security_extensions import (
    parse_proxy_defaults, pveproxy_checks, ssh_extended_checks,
)


def rec(text, status="ok"):
    return {"id": "0123", "status": status, "truncated": False, "_stdout": text}


class ProxyRules(unittest.TestCase):
    def test_read_only_fixed_path(self):
        self.assertTrue(allowed(("cat", "/etc/default/pveproxy")))
        self.assertFalse(allowed(("cat", "/etc/pve/priv/tfa.cfg")))
        self.assertFalse(allowed(("sh", "-c", "cat /etc/default/pveproxy")))
        self.assertFalse(allowed(("pvesh", "set", "/cluster/firewall/options",
                                  "--output-format", "json")))

    def test_proxy_excerpt_omits_unrelated_environment_credentials(self):
        fragment = _safe_proxy_excerpt(
            'ALLOW_FROM="192.0.2.0/24"\nPASSWORD=unsafevalue\n'
            'HTTP_PROXY=http://user:secret@proxy.example\n')
        self.assertIn('ALLOW_FROM=', fragment)
        self.assertNotIn('unsafevalue', fragment)
        self.assertNotIn('secret@', fragment)

    def test_sourced_proxy_config_cannot_be_trusted_as_static(self):
        fragment = _safe_proxy_excerpt('source /etc/private-policy\n')
        self.assertEqual([x["rule_id"] for x in pveproxy_checks({
            "pveproxy-defaults": rec(fragment)
        })], ["PVE_PROXY_CONFIG_UNKNOWN"])

    def test_missing_or_failed_input_unknown(self):
        self.assertEqual([f["rule_id"] for f in pveproxy_checks({})],
                         ["PVE_PROXY_CONFIG_UNKNOWN"])
        self.assertEqual([f["severity"] for f in pveproxy_checks({
            "pveproxy-defaults": rec("", "unavailable")
        })], ["unknown"])

    def test_empty_configuration_defaults_to_observational_warning(self):
        findings = pveproxy_checks({"pveproxy-defaults": rec("# comments only\n")})
        self.assertEqual([f["rule_id"] for f in findings],
                         ["PVE_PROXY_HOST_FILTER_ABSENT"])
        self.assertEqual(findings[0]["evidence_ids"], ["0123"])
        self.assertIn("not a WAN-exposure test", findings[0]["detail"])

    def test_bounded_allowlist_and_denyall(self):
        self.assertEqual(pveproxy_checks({"pveproxy-defaults": rec(
            'ALLOW_FROM="192.0.2.0/24,198.51.100.1"\nDENY_FROM=all\n')}),
            [])

    def test_deny_policy_with_allowlist(self):
        self.assertEqual(pveproxy_checks({"pveproxy-defaults": rec(
            'ALLOW_FROM="2001:db8::1"\nPOLICY=deny\n')}),
            [])

    def test_single_bound_ip_does_not_claim_wildcard(self):
        for addr in ("192.0.2.2", "2001:db8::2"):
            self.assertEqual(pveproxy_checks({"pveproxy-defaults": rec(
                f'LISTEN_IP="{addr}"\n')}), [])

    def test_wildcard_listen_does_not_count_as_restriction(self):
        for addr in ("0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0"):
            with self.subTest(addr=addr):
                findings = pveproxy_checks({"pveproxy-defaults": rec(
                    f'LISTEN_IP="{addr}"\n')})
                self.assertEqual(findings[0]["rule_id"],
                                 "PVE_PROXY_HOST_FILTER_ABSENT")

    def test_allow_all_in_deny_policy_is_not_restricted(self):
        for address in ("all", "0.0.0.0/0", "::/0"):
            findings = pveproxy_checks({"pveproxy-defaults": rec(
                f'ALLOW_FROM="{address}"\nPOLICY="deny"\n')})
            self.assertEqual(findings[0]["rule_id"],
                             "PVE_PROXY_HOST_FILTER_ABSENT")

    def test_quoted_inline_comments_and_later_assignment(self):
        options = parse_proxy_defaults(
            'POLICY=deny\nexport POLICY="allow" # later wins\n'
            "ALLOW_FROM='192.0.2.0/24'\nDENY_FROM='all'\n")
        self.assertEqual(options["POLICY"], "allow")
        self.assertEqual(options["ALLOW_FROM"], "192.0.2.0/24")
        self.assertEqual(pveproxy_checks({"pveproxy-defaults": rec(
            "ALLOW_FROM='192.0.2.0/24'\nDENY_FROM='all'\n")}), [])

    def test_dynamic_or_unparseable_config_unknown(self):
        for item in ('ALLOW_FROM="$MGMT_SUBNET"\n',
                     'LISTEN_IP="192.0.2.2\n',
                     'LISTEN_IP=not-an-ip\n',
                     'POLICY=dynamic\n'):
            with self.subTest(item=item):
                findings = pveproxy_checks({"pveproxy-defaults": rec(item)})
                self.assertEqual(findings[0]["rule_id"],
                                 "PVE_PROXY_CONFIG_UNKNOWN")


class SSHRules(unittest.TestCase):
    def test_root_password_combination_and_high_tries(self):
        source = rec("permitrootlogin yes\npasswordauthentication yes\nmaxauthtries 9\n")
        findings = ssh_extended_checks({"sshd-effective": source})
        self.assertEqual({x["rule_id"] for x in findings},
                         {"SSH_ROOT_PASSWORD_PERMITTED", "SSH_MAX_AUTH_TRIES_HIGH"})
        self.assertEqual({x["severity"] for x in findings},
                         {"critical", "warning"})
        self.assertTrue(all(x["evidence_ids"] == ["0123"] for x in findings))

    def test_safe_root_mode_and_six_tries(self):
        self.assertEqual(ssh_extended_checks({"sshd-effective": rec(
            "permitrootlogin prohibit-password\npasswordauthentication yes\n"
            "maxauthtries 6\n")}), [])

    def test_missing_ssh_input_not_misclassified(self):
        self.assertEqual(ssh_extended_checks({}), [])
        self.assertEqual(ssh_extended_checks({"sshd-effective": rec(
            "permitrootlogin yes\npasswordauthentication yes\n", "error")}), [])


if __name__ == "__main__":
    unittest.main()
