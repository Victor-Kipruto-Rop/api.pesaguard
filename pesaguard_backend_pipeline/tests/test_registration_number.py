import unittest

from pesaguard.modules.onboarding.registration_number import registration_number_error


class RegistrationNumberTests(unittest.TestCase):
    def test_accepts_certificate_formats(self):
        for number, country in [
            ("BN/2014/123456", "Kenya"),
            (" bn/2014/123456 ", " Kenya "),
            ("BN-ABC12345", "Kenya"),
            ("PVT-ABC12345", "Kenya"),
            ("C.12345", "Kenya"),
            ("BN/14/123", "Uganda"),
            ("RC 123456", "Nigeria"),
        ]:
            with self.subTest(number=number, country=country):
                self.assertIsNone(registration_number_error(number, country))

    def test_kenyan_bn_slash_format_requires_four_year_and_six_serial_digits(self):
        for number in ["BN/14/123456", "BN/2014/12345", "BN/2014/1234567", "BN-2014-123456"]:
            with self.subTest(number=number):
                self.assertIn("BN/YYYY/NNNNNN", registration_number_error(number, "Kenya") or "")

    def test_rejects_empty_or_invalid_values(self):
        for number in [None, "", "---", "A", "X" * 81, "ABC_12"]:
            with self.subTest(number=number):
                self.assertIsNotNone(registration_number_error(number, "Kenya"))
