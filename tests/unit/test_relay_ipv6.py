"""
Связь с релеем по IPv6 (app/relay_ipv6.py).

Главное: в режиме off ничего не меняется; в auto xray уходит на IPv6 только
после успешной проверки; ссылка vless:// и синхронизация не теряют IPv4.
"""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from app import cascade_sync, relay_ipv6

URL = (
    "vless://00000000-0000-4000-8000-0000000000ff@203.0.113.10:8443"
    "?type=tcp&security=reality&pbk=EXAMPLEpublickeyEXAMPLEpublickeyEXAMPLEpub"
    "&fp=chrome&sni=dl.google.com&sid=0123456789abcdef&flow=xtls-rprx-vision#r"
)
RELAY_V6 = "2001:4860:4860::8888"
OWN_V6 = "2001:4860:4860::8844"

# /proc/net/if_inet6: глобальный, link-local, ULA, tentative.
IF_INET6 = "\n".join([
    "20014860486000000000000000008844 02 80 00 80     eth0",
    "fe800000000000009cceedfffee67340 02 40 20 80     eth0",
    "fd000000000000000000000000000001 02 40 00 80     eth0",
    "20014860486000000000000000000001 02 80 00 c0     eth0",
    "00000000000000000000000000000001 01 80 10 80       lo",
]) + "\n"
ROUTE_DEFAULT = (
    "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
    "fe800000000000009cceedfffee67340 00000400 00000000 00000000 00450003     eth0\n"
)
ROUTE_REJECT = (
    "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
    "00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n"
)


def relay(**kw):
    base = dict(id=1, position=0, vless_url=URL, sync_url="https://203.0.113.10:8001", ipv6=RELAY_V6)
    base.update(kw)
    return SimpleNamespace(**base)


def server(mode="auto", relays=None, **kw):
    base = dict(cascade_ipv6=mode, relays=relays if relays is not None else [relay()],
                host_ipv6="", ipv6_autofix=True, cascade_enabled=True)
    base.update(kw)
    return SimpleNamespace(**base)


class Base(unittest.TestCase):
    def setUp(self):
        tmp = Path(tempfile.mkdtemp(prefix="ipv6-test-"))
        self.if_inet6 = tmp / "if_inet6"
        self.route = tmp / "ipv6_route"
        self.if_inet6.write_text(IF_INET6)
        self.route.write_text(ROUTE_DEFAULT)
        for patch in (mock.patch.object(relay_ipv6, "PROC_IF_INET6", self.if_inet6),
                      mock.patch.object(relay_ipv6, "PROC_IPV6_ROUTE", self.route)):
            patch.start()
            self.addCleanup(patch.stop)
        relay_ipv6._state.update(checked_at=None, host_addresses=[], default_route=False,
                                 relays={}, repair=None)


class AddressTests(Base):
    def test_normalize(self):
        self.assertEqual(relay_ipv6.normalize_address(" [2001:4860:4860:0::8888]/64 "), RELAY_V6)
        self.assertEqual(relay_ipv6.normalize_address(""), "")
        for bad in ("203.0.113.1", "fe80::1", "fd00::1", "::1", "мусор"):
            with self.assertRaises(relay_ipv6.Ipv6Error):
                relay_ipv6.normalize_address(bad)

    def test_host_addresses_only_usable_global(self):
        found = relay_ipv6.host_addresses()
        self.assertEqual([a["address"] for a in found], [OWN_V6])
        self.assertEqual(found[0]["interface"], "eth0")

    def test_default_route(self):
        self.assertEqual(relay_ipv6.default_route(), "eth0")
        self.route.write_text(ROUTE_REJECT)
        self.assertIsNone(relay_ipv6.default_route())

    def test_missing_proc_is_not_an_error(self):
        self.if_inet6.unlink()
        self.route.unlink()
        self.assertEqual(relay_ipv6.host_addresses(), [])
        self.assertIsNone(relay_ipv6.default_route())


class DecisionTests(Base):
    def test_swap_host_keeps_everything_else(self):
        out = relay_ipv6.swap_host(URL, RELAY_V6)
        self.assertEqual(out, URL.replace("203.0.113.10", f"[{RELAY_V6}]"))

    def test_off_never_uses_ipv6(self):
        s = server("off")
        self.assertEqual(relay_ipv6.xray_url(s, s.relays[0]), URL)
        self.assertIsNone(relay_ipv6.sync_connect_host(s, s.relays[0]))

    def test_on_uses_ipv6_without_check(self):
        s = server("on")
        self.assertIn(f"[{RELAY_V6}]:8443", relay_ipv6.xray_url(s, s.relays[0]))
        self.assertEqual(relay_ipv6.sync_connect_host(s, s.relays[0]), RELAY_V6)

    def test_no_relay_address_means_ipv4(self):
        s = server("on", relays=[relay(ipv6="")])
        self.assertEqual(relay_ipv6.xray_url(s, s.relays[0]), URL)

    def test_auto_follows_last_check(self):
        s = server("auto")
        r = s.relays[0]
        self.assertEqual(relay_ipv6.xray_url(s, r), URL)  # ещё не проверяли
        with mock.patch.object(relay_ipv6, "tcp_check", return_value=(True, 12.0, None)) as tcp:
            relay_ipv6.check(s)
        ports = sorted(c.args[1] for c in tcp.call_args_list)
        self.assertEqual(ports, [8001, 8443])
        self.assertIn(f"[{RELAY_V6}]", relay_ipv6.xray_url(s, r))
        with mock.patch.object(relay_ipv6, "tcp_check", return_value=(False, None, "No route to host")):
            relay_ipv6.check(s)
        self.assertEqual(relay_ipv6.xray_url(s, r), URL)
        self.assertTrue(any("No route to host" in p for p in relay_ipv6.problems(s)))

    def test_off_does_not_probe_relays(self):
        with mock.patch.object(relay_ipv6, "tcp_check") as tcp:
            relay_ipv6.check(server("off"))
        tcp.assert_not_called()


class RepairTests(Base):
    def test_missing_own_address_is_a_problem(self):
        s = server(host_ipv6="2001:4860:4860::1234", relays=[])
        state = relay_ipv6.check(s)
        self.assertTrue(any("2001:4860:4860::1234" in p for p in relay_ipv6.problems(s, state)))

    def test_repair_adds_address_on_default_interface(self):
        s = server(host_ipv6="2001:4860:4860::1234", relays=[])
        done = SimpleNamespace(returncode=0, stderr="")
        with mock.patch.object(relay_ipv6.subprocess, "run", return_value=done) as run:
            result = relay_ipv6.repair(s)
        self.assertTrue(result["ok"])
        self.assertEqual(run.call_args.args[0],
                         ["ip", "-6", "addr", "add", "2001:4860:4860::1234/128", "dev", "eth0"])

    def test_repair_does_nothing_when_address_present(self):
        s = server(host_ipv6=OWN_V6, relays=[])
        with mock.patch.object(relay_ipv6.subprocess, "run") as run:
            result = relay_ipv6.repair(s)
        run.assert_not_called()
        self.assertTrue(result["ok"])
        self.assertEqual(result["actions"], [])

    def test_repair_without_address_explains(self):
        result = relay_ipv6.repair(server(relays=[]))
        self.assertFalse(result["ok"])
        self.assertIn("не вписан", result["error"])

    def test_refresh_repairs_only_when_allowed(self):
        with mock.patch.object(relay_ipv6, "repair") as rep:
            relay_ipv6.refresh(server("off", host_ipv6="2001:4860:4860::1234", relays=[]))
            rep.assert_not_called()
            relay_ipv6.refresh(server("auto", host_ipv6="2001:4860:4860::1234", relays=[],
                                      ipv6_autofix=False))
            rep.assert_not_called()
            rep.return_value = {"actions": []}
            relay_ipv6.refresh(server("auto", host_ipv6="2001:4860:4860::1234", relays=[]))
            rep.assert_called_once()


class SyncTests(unittest.TestCase):
    def test_relay_ipv6_from_answer(self):
        self.assertEqual(cascade_sync.relay_ipv6_from({"host_v6": RELAY_V6}), RELAY_V6)
        self.assertEqual(cascade_sync.relay_ipv6_from({"host_v6": "fe80::1"}), "")
        self.assertEqual(cascade_sync.relay_ipv6_from({}), "")

    def test_fetch_falls_back_to_ipv4(self):
        params = {"host": "203.0.113.10"}
        calls = []

        def fake(url, token, pin, connect_host=None):
            calls.append(connect_host)
            if connect_host:
                raise cascade_sync.SyncError("No route to host")
            return params, "ab" * 32

        with mock.patch.object(cascade_sync, "fetch_params", side_effect=fake), \
                mock.patch.object(cascade_sync, "build_url", return_value=URL):
            answer = cascade_sync._fetch("https://203.0.113.10:8001", "t", "", RELAY_V6)
        self.assertEqual(calls, [RELAY_V6, None])
        self.assertEqual(answer[2], URL)

    def test_relay_reported_address_is_stored(self):
        r = SimpleNamespace(id=7, vless_url=URL, sync_url="https://203.0.113.10:8001",
                            ipv6="", sync_error="x", sync_cert_pin="", synced_at=None,
                            relay_version=None)
        changed = cascade_sync._apply_answer(r, ({"host_v6": RELAY_V6}, "ab" * 32, URL))
        self.assertTrue(changed)
        self.assertEqual(r.ipv6, RELAY_V6)
        # Релей перестал сообщать адрес - вписанный не стирается.
        self.assertFalse(cascade_sync._apply_answer(r, ({}, "ab" * 32, URL)))
        self.assertEqual(r.ipv6, RELAY_V6)


if __name__ == "__main__":
    unittest.main()
