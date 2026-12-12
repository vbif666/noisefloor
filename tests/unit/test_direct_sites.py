"""
Свои исключения из каскада: разбор ввода администратора и правила xray.

Сценарий из задачи: вписать https://huggingface.co/, и трафик к
huggingface.co (и его поддоменам) идёт напрямую с первого сервера, мимо
релея. Работает и без разделения маршрутов по geoip.
"""
import unittest
from types import SimpleNamespace

from app import cascade, direct_sites

VALID_URL = (
    "vless://00000000-0000-4000-8000-0000000000ff@203.0.113.10:8443"
    "?type=tcp&security=reality&pbk=EXAMPLEpublickeyEXAMPLEpublickeyEXAMPLEpub"
    "&fp=chrome&sni=dl.google.com&sid=0123456789abcdef&flow=xtls-rprx-vision"
)
FB = {"port": 443, "dest": "www.microsoft.com:443", "sni": "www.microsoft.com",
      "private_key": "k", "short_id": "ab", "clients": ["00000000-0000-4000-8000-000000000001"]}


class ParseTests(unittest.TestCase):
    def test_url_becomes_host(self):
        self.assertEqual(direct_sites.normalize_entry("https://huggingface.co/"), "huggingface.co")
        self.assertEqual(direct_sites.normalize_entry("https://HuggingFace.co:443/models?x=1"), "huggingface.co")

    def test_bare_forms(self):
        self.assertEqual(direct_sites.normalize_entry("huggingface.co/models"), "huggingface.co")
        self.assertEqual(direct_sites.normalize_entry("huggingface.co:443"), "huggingface.co")
        self.assertEqual(direct_sites.normalize_entry("*.hf.co"), "hf.co")
        self.assertEqual(direct_sites.normalize_entry(".hf.co."), "hf.co")

    def test_idn_to_punycode(self):
        # SNI приходит в punycode, сравнивать надо с ним.
        self.assertEqual(direct_sites.normalize_entry("https://пример.рф/"), "xn--e1afmkfd.xn--p1ai")

    def test_addresses(self):
        self.assertEqual(direct_sites.normalize_entry("203.0.113.7"), "203.0.113.7")
        self.assertEqual(direct_sites.normalize_entry("198.51.100.9/24"), "198.51.100.0/24")
        self.assertEqual(direct_sites.normalize_entry("http://203.0.113.7:8080/x"), "203.0.113.7")

    def test_garbage_rejected(self):
        for bad in ("huggingface", "https://", "exa mple.com", "-bad.com", "1.2.3", "300.1.1.1"):
            with self.subTest(bad=bad), self.assertRaises(direct_sites.DirectSiteError):
                direct_sites.normalize_entry(bad)

    def test_list_comments_duplicates(self):
        text = "https://huggingface.co/\n\n# коммент\nhf.co  # загрузки\nhuggingface.co\n203.0.113.7, example.org"
        self.assertEqual(direct_sites.parse(text), ["huggingface.co", "hf.co", "203.0.113.7", "example.org"])

    def test_limit(self):
        text = "\n".join(f"s{i}.example.com" for i in range(direct_sites.MAX_ENTRIES + 1))
        with self.assertRaises(direct_sites.DirectSiteError):
            direct_sites.parse(text)


class ConfigTests(unittest.TestCase):
    def _config(self, direct=("huggingface.co", "203.0.113.0/24"), split=False, fallback=None):
        return cascade.build_xray_config(cascade.parse_vless_url(VALID_URL), "1.1.1.1",
                                         split_ru_direct=split, direct=list(direct), fallback=fallback)

    def _rules(self, config):
        return {r.get("ruleTag"): r for r in config["routing"]["rules"]}

    def _inbound(self, config):
        return next(i for i in config["inbounds"] if i["tag"] == "cascade-in")

    def test_rules_go_direct_without_split(self):
        rules = self._rules(self._config())
        self.assertEqual(rules["nf-direct-domain"]["domain"], ["domain:huggingface.co"])
        self.assertEqual(rules["nf-direct-domain"]["outboundTag"], "direct")
        self.assertEqual(rules["nf-direct-domain"]["inboundTag"], ["cascade-in"])
        self.assertEqual(rules["nf-direct-ip"]["ip"], ["203.0.113.0/24"])

    def test_before_default(self):
        tags = [r.get("ruleTag") for r in self._config()["routing"]["rules"]]
        self.assertLess(tags.index("nf-direct-ip"), tags.index("nf-default"))

    def test_order_with_split(self):
        tags = [r.get("ruleTag") for r in self._config(split=True)["routing"]["rules"]]
        self.assertLess(tags.index("nf-private"), tags.index("nf-direct-domain"))
        self.assertLess(tags.index("nf-direct-ip"), tags.index("nf-fallback"))
        self.assertLess(tags.index("nf-fallback"), tags.index("nf-ru"))

    def test_sniffing_route_only(self):
        # Имя от сниффинга нужно для правил, но не должно подменять адрес:
        # иначе правило по адресу не с чем сравнить.
        self.assertTrue(self._inbound(self._config())["sniffing"].get("routeOnly"))
        self.assertNotIn("routeOnly", self._inbound(self._config(direct=()))["sniffing"])

    def test_empty_list_changes_nothing(self):
        plain = cascade.build_xray_config(cascade.parse_vless_url(VALID_URL), "1.1.1.1")
        self.assertEqual(self._config(direct=()), plain)

    def test_vless_fallback_gets_rules(self):
        rules = self._rules(self._config(fallback=FB))
        self.assertEqual(rules["nf-direct-domain-vless"]["inboundTag"], [cascade.FALLBACK_TAG])
        tags = [r.get("ruleTag") for r in self._config(fallback=FB)["routing"]["rules"]]
        self.assertLess(tags.index("nf-vless-local"), tags.index("nf-direct-domain-vless"))
        self.assertLess(tags.index("nf-direct-ip-vless"), tags.index("nf-vless"))

    def test_direct_list_skips_broken_lines(self):
        server = SimpleNamespace(cascade_direct_sites="huggingface.co\nне сайт\n\nhuggingface.co\n203.0.113.7")
        self.assertEqual(cascade.direct_list(server), ["huggingface.co", "203.0.113.7"])


if __name__ == "__main__":
    unittest.main()
