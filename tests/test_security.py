
import unittest

from cryptography.fernet import InvalidToken
from encryption import encrypt_data, decrypt_data
from app import valid_database_id


class TestEncryption(unittest.TestCase):
    """Test confidential data encryption and decryption."""

    def test_encryption_hides_plaintext(self):
        original = "Confidential student information"
        encrypted = encrypt_data(original)

        self.assertNotEqual(original, encrypted)
        self.assertNotIn(original, encrypted)

    def test_successful_decryption(self):
        original = "Student accommodation request"
        encrypted = encrypt_data(original)

        self.assertEqual(decrypt_data(encrypted), original)

    def test_randomised_encryption(self):
        original = "Confidential staff note"

        first = encrypt_data(original)
        second = encrypt_data(original)

        self.assertNotEqual(first, second)

    def test_invalid_ciphertext(self):
        with self.assertRaises(InvalidToken):
            decrypt_data("invalid-encrypted-data")

    def test_unicode_encryption(self):
        original = "विद्यार्थी सहायता"

        self.assertEqual(
            decrypt_data(encrypt_data(original)),
            original
        )


class TestInputValidation(unittest.TestCase):
    """Test database identifier validation."""

    def test_valid_database_id(self):
        self.assertTrue(valid_database_id(1))
        self.assertTrue(valid_database_id(100))

    def test_zero_id(self):
        self.assertFalse(valid_database_id(0))

    def test_negative_id(self):
        self.assertFalse(valid_database_id(-1))

    def test_invalid_data_types(self):
        for value in [None, "abc", "123", 1.5]:
            with self.subTest(value=value):
                self.assertFalse(valid_database_id(value))

    def test_integer_boundary(self):
        self.assertTrue(
            valid_database_id(9223372036854775807)
        )

        self.assertFalse(
            valid_database_id(9223372036854775808)
        )


if __name__ == "__main__":
    unittest.main()
