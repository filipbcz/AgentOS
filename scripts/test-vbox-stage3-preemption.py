import unittest

import vbox_stage3_preemption as proof


def row(kind, *numbers):
    return proof.PREFIX + kind + b" " + b" ".join(f"{n:016x}".encode() for n in numbers) + b"\r\n"


def exit_row(pid):
    return f"AGENTOS USER EXIT PID={pid:016x} CR3={pid*4096:016x} STATUS={0:016x}\r\n".encode()


def records(second_cpu=False, sequential=False):
    raw = proof.COMMAND + row(b"FORK",4,5,0) + row(b"FORK",4,6,1)
    for pid in (5,6):
        cpu = int(second_cpu and pid==6)
        raw += row(b"PAGES",pid,4,0,4096,2,4098)
        for i in range(24):
            start = 1 + i*500000000 + (200000000 if sequential else 100000000)*(pid-5)
            raw += row(b"WINDOW",pid,i,cpu,cpu,0,0,start,start+175000000)
        raw += exit_row(pid)
    return raw + row(b"REAP",4,5,0) + row(b"REAP",4,6,1) + exit_row(4) + proof.REPLY


class ProofTests(unittest.TestCase):
    def test_requires_observed_interleaving_in_userspace(self):
        self.assertEqual(proof.verify_prefix(records(),{0},{1,2,3},set())[1]["preemptions"],
                         {0:{5:24,6:24}})
        for bad in (records(second_cpu=True),records(sequential=True),
                    records().replace(row(b"PAGES",5,4,0,4096,2,4098),b""),
                    records().replace(exit_row(5),b"")):
            with self.subTest(length=len(bad)), self.assertRaises(ValueError):
                proof.verify_prefix(bad,{0},{1,2,3},set())


if __name__ == "__main__":
    unittest.main()
