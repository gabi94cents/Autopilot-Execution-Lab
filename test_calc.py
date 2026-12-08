import unittest
from src.calc import add, divide

class CalcTest(unittest.TestCase):
    def test_add(self):
        self.assertEqual(add(2, 3), 5)
    def test_negative(self):
        self.assertEqual(add(-2, 3), 1)
    def test_divide(self):
        self.assertEqual(divide(10, 2), 5)
    def test_zero(self):
        with self.assertRaises(ValueError):
            divide(1, 0)

if __name__ == '__main__':
    unittest.main()
