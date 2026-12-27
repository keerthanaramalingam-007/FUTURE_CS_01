
import unittest
from src.nmap_scanner import validate_target


class TestNmapScanner(unittest.TestCase):

    def test_valid_localhost(self):
        self.assertEqual(
            validate_target("127.0.0.1"),
            "127.0.0.1"
        )

    def test_valid_domain(self):
        self.assertEqual(
            validate_target("example.com"),
            "example.com"
        )

    def test_valid_ip(self):
        self.assertEqual(
            validate_target("192.168.1.1"),
            "192.168.1.1"
        )

    def test_empty_target(self):
        with self.assertRaises(ValueError):
            validate_target("")

    def test_invalid_target(self):
        with self.assertRaises(ValueError):
            validate_target("invalid target!")

    def test_invalid_double_dots(self):
        with self.assertRaises(ValueError):
            validate_target("example..com")


if __name__ == "__main__":
    unittest.main()
