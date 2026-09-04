import sys
import unittest
from unittest.mock import AsyncMock, patch

import MXray


class DetectEmailColumnTests(unittest.TestCase):
    def setUp(self):
        self.analyzer = MXray.EmailDomainAnalyzer(check_website=False)

    def test_fuzzy_match_requires_an_address_or_domain_value(self):
        for metadata_header, metadata_value in [
            ("recipient_count", "12"),
            ("recipient_status", "delivered"),
        ]:
            with self.subTest(metadata_header=metadata_header):
                header = ["contact_address", metadata_header]
                row = ["person@gmail.com", metadata_value]

                self.assertEqual(
                    self.analyzer.detect_email_column(header, row),
                    (0, "contact_address"),
                )

    def test_sender_columns_do_not_override_recipient_address(self):
        for sender_header, sender_first in [
            ("sender_email", False),
            ("from_email", False),
            ("sender_email", True),
        ]:
            with self.subTest(sender_header=sender_header, sender_first=sender_first):
                header = [sender_header, "address"] if sender_first else ["address", sender_header]
                row = (
                    ["mailer@vendor.example", "person@gmail.com"]
                    if sender_first
                    else ["person@gmail.com", "mailer@vendor.example"]
                )
                expected_index = 1 if sender_first else 0

                self.assertEqual(
                    self.analyzer.detect_email_column(header, row),
                    (expected_index, "address"),
                )

    def test_non_address_recipient_column_does_not_override_address(self):
        header = ["address", "recipient"]
        row = ["person@gmail.com", "Jane Doe"]

        self.assertEqual(
            self.analyzer.detect_email_column(header, row),
            (0, "address"),
        )

    def test_valid_fuzzy_recipient_header_is_selected(self):
        header = ["id", "recipient_address"]
        row = ["123", "person@gmail.com"]

        self.assertEqual(
            self.analyzer.detect_email_column(header, row),
            (1, "recipient_address"),
        )


class CommandLineTests(unittest.TestCase):
    def test_column_override_is_forwarded_to_analyzer(self):
        argv = ["MXray.py", "input.csv", "csv", "--column", "recipientDomain"]

        with patch.object(sys, "argv", argv), patch.object(
            MXray.EmailDomainAnalyzer,
            "process_entries_async",
            new_callable=AsyncMock,
        ) as process_entries:
            MXray.main()

        process_entries.assert_awaited_once()
        self.assertEqual(
            process_entries.await_args.kwargs["email_column_name"],
            "recipientDomain",
        )


if __name__ == "__main__":
    unittest.main()
