import unittest

from main import greet


class TestGreet(unittest.TestCase):
    def test_default(self):
        self.assertEqual(greet(), "Hello, World!")

    def test_name(self):
        self.assertEqual(greet("Cyber"), "Hello, Cyber!")


if __name__ == "__main__":
    unittest.main()
