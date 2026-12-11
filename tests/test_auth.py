import unittest
from unittest.mock import patch

from src.auth import create_session, hash_password, read_session, verify_password


class AuthenticationHelpersTests(unittest.TestCase):
    def test_password_hash_is_salted_and_verified(self):
        first_hash = hash_password("correct horse battery staple")
        second_hash = hash_password("correct horse battery staple")

        self.assertNotEqual(first_hash, second_hash)
        self.assertTrue(verify_password("correct horse battery staple", first_hash))
        self.assertFalse(verify_password("incorrect password", first_hash))

    def test_session_requires_valid_signature_and_expiry(self):
        secret = b"a sufficiently long session signing secret"
        token, csrf_token = create_session("teacher", secret)

        session = read_session(token, secret)
        self.assertEqual(session["sub"], "teacher")
        self.assertEqual(session["role"], "admin")
        self.assertEqual(session["csrf"], csrf_token)
        self.assertIsNone(read_session(token, b"a different signing secret"))

        encoded_payload, signature = token.split(".")
        replacement = "A" if encoded_payload[0] != "A" else "B"
        tampered_token = f"{replacement}{encoded_payload[1:]}.{signature}"
        self.assertIsNone(read_session(tampered_token, secret))

        with patch("src.auth.time.time", return_value=2**31):
            self.assertIsNone(read_session(token, secret))


if __name__ == "__main__":
    unittest.main()
