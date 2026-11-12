"""node_exporter-inspired /proc network/disk counter sample and rate tests."""
import unittest
from pve_deepaudit.system_counters import counter_snapshot
from pve_deepaudit.history import diff_reports


def r(i, body, status="ok"):
    return {"id": i, "status": status, "truncated": False, "_stdout": body}


class CounterTests(unittest.TestCase):
    def setUp(self):
        self.records = {
            "host-netdev": r("1", """Inter-| Receive | Transmit
 iface |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed
 eth0: 1000 2 0 0 0 0 0 0  2000 2 1 0 0 0 0 0
 lo: 50 1 0 0 0 0 0 0 50 1 0 0 0 0 0 0
"""),
            "host-diskstats": r("2", "8 0 sda 10 0 100 3 20 0 200 4 0 9 11\\n"),
        }
        self.disks = [{"device": "/dev/sda", "identity": "serial-sha256:abc",
                       "identity_confidence": "serial"}]

    def test_snapshot_is_bounded_and_minimized(self):
        snapshot = counter_snapshot(self.records, self.disks)
        self.assertEqual(snapshot["status"], "observed")
        self.assertEqual(snapshot["interfaces"]["eth0"]["rx_bytes"], 1000)
        self.assertEqual(snapshot["disks"]["serial-sha256:abc"]["read_sectors_512"], 100)
        self.assertNotIn("sda", str(snapshot))
        self.assertEqual(snapshot["evidence_ids"], ["1", "2"])

    def test_two_point_delta_and_counter_reset(self):
        old = counter_snapshot(self.records, self.disks)
        new = {"status": "observed",
               "interfaces": {"eth0": {"rx_bytes": 4000, "tx_bytes": 5000}},
               "disks": {"serial-sha256:abc": {
                   "read_sectors_512": 130, "write_sectors_512": 250}}}
        before = {"created_at": "2026-11-12T00:00:00Z", "metrics": {"system_counters": old}}
        after = {"created_at": "2026-11-12T00:01:00Z", "metrics": {"system_counters": new}}
        rates = diff_reports(before, after)["counter_rates"]
        self.assertEqual(rates["status"], "observed")
        self.assertEqual(rates["net_bytes_per_second"]["eth0"]["rx_bytes_per_sec"], 50)
        self.assertEqual(rates["disk_bytes_per_second"]["serial-sha256:abc"]["read_bytes_per_sec"], 256)
        new["interfaces"]["eth0"]["rx_bytes"] = 1
        self.assertNotIn("eth0", diff_reports(before, after)["counter_rates"]["net_bytes_per_second"])

    def test_unverified_source_never_marks_observed(self):
        self.records["host-netdev"]["status"] = "error"
        self.assertEqual(counter_snapshot(self.records, self.disks)["status"], "partial")

if __name__ == "__main__":
    unittest.main()
