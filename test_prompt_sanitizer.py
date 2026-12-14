import unittest

from prompt_sanitizer import sanitize


class SanitizeTests(unittest.TestCase):
    def test_email_and_assigned_secret(self):
        cleaned, counts = sanitize("mail me@example.com password=hunter2")
        self.assertNotIn("me@example.com", cleaned)
        self.assertNotIn("hunter2", cleaned)
        self.assertEqual(counts["email"], 1)
        self.assertEqual(counts["assigned_secret"], 1)

    def test_api_key_shape(self):
        cleaned, counts = sanitize("key sk-EXAMPLEONLY1234567890")
        self.assertIn("[REDACTED_API_KEY]", cleaned)
        self.assertEqual(counts["api_key"], 1)

    def test_luhn_card_only(self):
        cleaned, counts = sanitize("test card 4111 1111 1111 1111, order 1234 5678 9012")
        self.assertIn("[REDACTED_CARD]", cleaned)
        self.assertEqual(counts["card"], 1)

    def test_plain_study_text_is_unchanged(self):
        text = "Explain lateral folding in embryology."
        self.assertEqual(sanitize(text), (text, {}))


if __name__ == "__main__":
    unittest.main()
