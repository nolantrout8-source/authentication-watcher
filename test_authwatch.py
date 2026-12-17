import unittest
from authwatch import parse, detect

class T(unittest.TestCase):
    def test_sample(self):
        with open("sample.log") as f:
            kinds = {k for _, k in detect(parse(f))}
        self.assertEqual(kinds, {"brute_force", "success_after_failures", "password_spray"})

    def test_slow_failures_ignored(self):
        lines = [f"Dec 10 {h:02}:00:00 h sshd[1]: Failed password for a from 192.0.2.1 port 1 ssh2" for h in range(8)]
        self.assertEqual(detect(parse(lines)), {})

if __name__ == "__main__":
    unittest.main()
