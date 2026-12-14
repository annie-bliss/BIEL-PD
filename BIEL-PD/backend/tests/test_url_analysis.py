import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from backend.app.url_analysis import analyze_url
import corpus


def codes(result):
    return {item["code"] for item in result["indicators"]}


class URLEngineTests(unittest.TestCase):
    # ---- behaviour kept from the original engine ----------------------------------------------------
    def test_basic_https_url_has_no_indicators(self):
        result = analyze_url("https://example.com")
        self.assertEqual(result["risk_indicator_count"], 0)
        self.assertIsNone(result["model_prediction"])

    def test_ip_and_keyword_indicators_are_reported(self):
        result = analyze_url("http://192.0.2.10/login/verify")
        self.assertIn("IP_HOST", codes(result))
        self.assertIn("SENSITIVE_KEYWORDS", codes(result))
        self.assertNotIn("MANY_SUBDOMAINS", codes(result))

    def test_chinese_idn_is_not_flagged_just_for_unicode_or_punycode(self):
        unicode_result = analyze_url("http://新华网.cn")
        punycode_result = analyze_url("http://" + "新华网.cn".encode("idna").decode("ascii"))
        self.assertTrue(unicode_result["observations"]["hostname_is_idn"])
        self.assertTrue(punycode_result["observations"]["hostname_is_idn"])
        self.assertLess(unicode_result["verdict"]["score"], 25)
        self.assertLess(punycode_result["verdict"]["score"], 25)
        self.assertNotIn("PUNYCODE", codes(unicode_result))

    def test_hyphens_alone_are_not_a_phishing_indicator(self):
        result = analyze_url("https://my-little-flower-shop.com")
        self.assertNotIn("HYPHENATED_HOST", codes(result))
        self.assertNotIn("HYPHEN_HEAVY", codes(result))
        self.assertLess(result["verdict"]["score"], 25)

    def test_paypal_lookalike_using_digit_one_is_flagged(self):
        result = analyze_url("https://www.paypa1.com")
        brand = next(i for i in result["indicators"] if i["code"] == "BRAND_LOOKALIKE")
        self.assertEqual(brand["brand"], "paypal")
        self.assertEqual(brand["severity"], "high")

    def test_exact_paypal_domain_is_not_flagged_as_lookalike(self):
        result = analyze_url("https://www.paypal.com")
        self.assertNotIn("BRAND_LOOKALIKE", codes(result))
        self.assertEqual(result["verdict"]["level"], "trusted")

    def test_other_brand_typo_is_flagged(self):
        self.assertIn("BRAND_LOOKALIKE", codes(analyze_url("https://g00gle.com")))

    # ---- behaviour intentionally changed -----------------------------------------------------------------
    def test_scheme_is_optional(self):
        result = analyze_url("paypal-verify-account.top/login")
        self.assertTrue(result["observations"]["assumed_scheme"])
        self.assertGreaterEqual(result["verdict"]["score"], 50)

    def test_embedded_credentials_are_analysed_not_rejected(self):
        result = analyze_url("https://www.paypal.com@evil-host.ru/signin")
        self.assertIn("AT_SYMBOL", codes(result))
        self.assertEqual(result["observations"]["hostname"], "evil-host.ru")
        self.assertGreaterEqual(result["verdict"]["score"], 75)

    def test_defanged_links_are_restored(self):
        result = analyze_url("hxxps://secure-paypal-login[.]top/verify")
        self.assertTrue(result["observations"]["defanged_input"])
        self.assertGreaterEqual(result["verdict"]["score"], 75)

    def test_rejects_garbage(self):
        for bad in ["", "   ", "ftp://example.com/file", "https://", "https://exa mple.com"]:
            with self.assertRaises(ValueError, msg=bad):
                analyze_url(bad)

    def test_javascript_and_data_urls_are_high_risk(self):
        self.assertEqual(analyze_url("javascript:alert(1)")["verdict"]["level"], "phishing")
        self.assertEqual(analyze_url("data:text/html;base64,PGgxPmhpPC9oMT4=")["verdict"]["level"], "phishing")

    def test_obfuscated_ip_forms(self):
        for url in ("http://3232235777/login", "http://0xC0A80001/", "http://[::1]/x"):
            self.assertIn("IP_HOST", codes(analyze_url(url)))

    def test_lookalike_hosting_does_not_inherit_platform_trust(self):
        result = analyze_url("https://paypal-login-verify.github.io/")
        self.assertIn("BRAND_IN_SUBDOMAIN", codes(result))
        self.assertGreaterEqual(result["verdict"]["score"], 75)

    def test_recognised_sites_keep_clean_verdict(self):
        for url in ("https://docs.python.org/3/", "https://www.google.com/search?q=a+login", "https://accounts.google.com/signin"):
            self.assertLess(analyze_url(url)["verdict"]["score"], 25, url)

    def test_result_shape_is_stable_for_the_ui(self):
        result = analyze_url("https://paypa1-login.top")
        for key in ("verdict", "indicators", "observations", "disclaimer", "risk_indicator_count", "submitted_url"):
            self.assertIn(key, result)
        for key in ("level", "label", "score", "summary", "advice"):
            self.assertIn(key, result["verdict"])
        for item in result["indicators"]:
            self.assertTrue({"code", "label", "severity", "weight", "detail"} <= set(item))


class CorpusRegressionTests(unittest.TestCase):
    """Hand-written pattern corpus. A regression guard, NOT a benchmark (see corpus.py)."""

    def test_every_brand_phish_pattern_is_at_least_suspicious(self):
        missed = [u for u in corpus.PHISHING if analyze_url(u)["verdict"]["score"] < 50]
        self.assertEqual(missed, [])

    def test_lure_only_patterns_raise_at_least_caution(self):
        missed = [u for u in corpus.PHISHING_LURE_ONLY if analyze_url(u)["verdict"]["score"] < 25]
        self.assertEqual(missed, [])

    def test_legitimate_urls_stay_below_caution(self):
        flagged = [(u, analyze_url(u)["verdict"]["score"]) for u in corpus.LEGITIMATE if analyze_url(u)["verdict"]["score"] >= 25]
        self.assertEqual(flagged, [])


if __name__ == "__main__":
    unittest.main()
