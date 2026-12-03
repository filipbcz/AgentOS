import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import vbox_runtime_idle as idle


def snapshot(seconds, cpus=(0, 1)):
    fields = {"cNsTotal": seconds * 10**9, "cNsExecuting": seconds * 10**6,
              "cNsHalted": seconds * 990 * 10**6, "cPeriodsHalted": seconds}
    return "<Statistics>" + "".join(
        f'<U64 name="/TM/CPU/{cpu:02d}/{name}" val="{value}"/>'
        for cpu in cpus for name, value in fields.items()) + "</Statistics>"


class IdleWindow(unittest.TestCase):
    def measure(self, make_sample):
        current = [0]
        def sleep(seconds):
            current[0] += seconds
        def read(vm):
            return make_sample(current)
        with tempfile.TemporaryDirectory() as tmp, patch.object(idle, "statistics", side_effect=read), \
                patch.object(idle.time, "sleep", side_effect=sleep), \
                patch.object(idle.time, "monotonic", side_effect=lambda:current[0]):
            directory = Path(tmp)
            result = idle.observe("guest", 2, directory)
            idle.replay(directory, 2)
            return result

    def test_waits_for_complete_interval(self):
        result = self.measure(lambda now: snapshot(max(0,now[0]-2) if now[0] else 0))
        self.assertEqual(result["vbox_cpu_deltas"][1]["cNsTotal"], 30 * 10**9)
        self.assertEqual(result["quiet_host_seconds"],32)

    def test_late_host_probe_can_use_a_recent_baseline(self):
        def read(now):
            if now[0] == 30:
                now[0] = 42
            return snapshot(now[0])
        result = self.measure(read)
        self.assertEqual(result["vbox_cpu_deltas"][0]["cNsTotal"],38 * 10**9)
        self.assertEqual(result["quiet_host_seconds"],38)

    def test_missing_duplicate_or_stalled_cpu(self):
        for sample in (lambda now:snapshot(now[0],(0,)),
                       lambda now:snapshot(now[0],(0,0,1)),
                       lambda now:snapshot(0)):
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                self.measure(sample)

    def test_keeps_host_upper_bound_and_full_clock_agreement(self):
        before, after = (idle.idle_counters(snapshot(n),2) for n in (0,35))
        for low,high in ((30,42),(30,40.5),(30,38.5)):
            if (low,high)==(30,38.5):
                after = idle.idle_counters(snapshot(30),2)
            with self.subTest(low=low,high=high), self.assertRaises(ValueError):
                idle.measure_window(before,after,low,high)


if __name__ == "__main__":
    unittest.main()
