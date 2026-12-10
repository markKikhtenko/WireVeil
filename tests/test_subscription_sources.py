import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import local_checker
from subscription_sources import (
    SubscriptionSource,
    import_subscription_sources,
    load_subscription_sources,
    save_subscription_sources,
    selected_sources_identity,
    source_name_from_url,
    subscription_sources_from_file,
    subscription_url_list_text,
)


def vless_uri(host: str) -> str:
    return (
        "vless://550e8400-e29b-41d4-a716-446655440000@"
        f"{host}:443?security=tls"
    )


class SubscriptionSourcePersistenceTests(unittest.TestCase):
    def test_sources_round_trip_with_selection(self):
        sources = [
            SubscriptionSource("one", "Первый", "url", "https://one.test/sub", True),
            SubscriptionSource("two", "Второй", "file", "C:/vpn/two.txt", False),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sources.json"
            save_subscription_sources(path, sources)

            loaded = load_subscription_sources(path)

        self.assertEqual(sources, loaded)

    def test_url_display_hides_credentials_and_query(self):
        source = SubscriptionSource(
            "private",
            "Private",
            "url",
            "https://user:secret@example.com:8443/sub?token=private",
        )

        self.assertEqual("https://example.com:8443/sub", source.display)

    def test_naive_endpoint_display_and_generated_name_hide_path_secrets(self):
        url = (
            "https://private.example/naive/v1/"
            "private-user-token/private-password-token#Naive"
        )
        source = SubscriptionSource("private-naive", "Unsafe", "url", url)

        self.assertEqual(
            "https://private.example/naive/v1/<redacted>", source.display
        )
        self.assertEqual("private.example · NaïveProxy", source_name_from_url(url))
        self.assertNotIn("private-password-token", source.display)

    def test_loading_saved_naive_source_replaces_legacy_secret_name(self):
        url = (
            "https://private.example/naive/v1/"
            "private-user-token/private-password-token#Naive"
        )
        payload = {
            "version": 1,
            "sources": [
                {
                    "id": "legacy-naive",
                    "name": "private.example · private-password-token",
                    "kind": "url",
                    "value": url,
                    "selected": True,
                }
            ],
        }
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sources.json"
            path.write_text(json.dumps(payload), encoding="utf-8")

            loaded = load_subscription_sources(path)

        self.assertEqual("private.example · NaïveProxy", loaded[0].name)
        self.assertNotIn("private-password-token", loaded[0].name)

    def test_identity_uses_only_selected_sources(self):
        first = SubscriptionSource("one", "One", "url", "https://one.test/sub")
        ignored = SubscriptionSource(
            "two", "Two", "url", "https://two.test/sub", selected=False
        )

        self.assertEqual(
            selected_sources_identity([first]),
            selected_sources_identity([first, ignored]),
        )

    def test_url_list_export_contains_only_unique_url_sources(self):
        sources = (
            SubscriptionSource("one", "One", "url", "https://one.test/sub"),
            SubscriptionSource("file", "File", "file", "C:/vpn/keys.txt"),
            SubscriptionSource("copy", "Copy", "url", "https://one.test/sub"),
            SubscriptionSource("two", "Two", "url", "https://two.test/sub"),
        )

        self.assertEqual(
            "https://one.test/sub\nhttps://two.test/sub\n",
            subscription_url_list_text(sources),
        )

    def test_exported_txt_expands_back_to_individual_url_sources(self):
        content = subscription_url_list_text(
            (
                SubscriptionSource("one", "One", "url", "https://one.test/sub"),
                SubscriptionSource("two", "Two", "url", "https://two.test/sub"),
            )
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "WireVeil-subscriptions.txt"
            path.write_text(content, encoding="utf-8")

            imported = subscription_sources_from_file(path)

        self.assertEqual(["url", "url"], [source.kind for source in imported])
        self.assertEqual(
            ["https://one.test/sub", "https://two.test/sub"],
            [source.value for source in imported],
        )

    def test_regular_subscription_txt_stays_a_file_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "keys.txt"
            path.write_text(vless_uri("one.example.com") + "\n", encoding="utf-8")

            imported = subscription_sources_from_file(path)

        self.assertEqual(1, len(imported))
        self.assertEqual("file", imported[0].kind)


class SubscriptionSourceImportTests(unittest.TestCase):
    def test_selected_sources_are_merged_and_deduplicated(self):
        first = vless_uri("one.example.com")
        second = vless_uri("two.example.com")
        sources = (
            SubscriptionSource("one", "One", "text", f"{first}\n{second}"),
            SubscriptionSource("two", "Two", "text", second),
            SubscriptionSource(
                "off", "Off", "text", vless_uri("ignored.example.com"), False
            ),
        )

        imported, failures = import_subscription_sources(sources)

        self.assertEqual((first, second), imported.lines)
        self.assertEqual(1, imported.duplicates)
        self.assertEqual((), failures)

    def test_broken_source_does_not_discard_valid_selected_source(self):
        valid = vless_uri("one.example.com")
        sources = (
            SubscriptionSource("bad", "Bad", "text", "not a subscription"),
            SubscriptionSource("good", "Good", "text", valid),
        )

        imported, failures = import_subscription_sources(sources)

        self.assertEqual((valid,), imported.lines)
        self.assertEqual("Bad", failures[0][0])

    def test_empty_selection_is_rejected(self):
        sources = (
            SubscriptionSource("off", "Off", "text", vless_uri("off.test"), False),
        )

        with self.assertRaises(local_checker.LocalCheckError):
            import_subscription_sources(sources)

    def test_naive_source_failure_does_not_repeat_path_secret(self):
        source = SubscriptionSource(
            "private-naive",
            "private.example · private-password-token",
            "url",
            "https://private.example/naive/v1/"
            "private-user-token/private-password-token#Naive",
        )
        original_import = local_checker.import_subscription

        def import_or_fail(value: str):
            if value.startswith("https://"):
                raise local_checker.LocalCheckError("invalid subscription")
            return original_import(value)

        with mock.patch.object(
            local_checker,
            "import_subscription",
            side_effect=import_or_fail,
        ):
            _imported, failures = import_subscription_sources(
                (
                    source,
                    SubscriptionSource(
                        "valid", "Valid", "text", vless_uri("valid.example")
                    ),
                )
            )

        self.assertEqual("private.example · NaïveProxy", failures[0][0])
        self.assertNotIn("private-password-token", str(failures))


if __name__ == "__main__":
    unittest.main()
