"""Run the fixture's acceptance suite using only the standard library."""

from __future__ import annotations

import unittest

from calculator import total


class AcceptanceTests(unittest.TestCase):
    def test_total_accounts_for_every_value(self) -> None:
        self.assertEqual(total([4, 5, 6]), 15)


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(AcceptanceTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
