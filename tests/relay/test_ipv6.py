"""
IPv6 релея: какой адрес он сообщает панели в /api/sync и что синхронизация
слушает IPv4 и IPv6 одним сокетом.
"""
import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="relay-test-"))
os.environ.setdefault("ADMIN_PASSWORD", "test")

import app  # noqa: E402
import tls_serve  # noqa: E402
from test_config_apply import NOW, make_creds  # noqa: E402

# temporary (01), глобальный, deprecated (20), link-local.
IF_INET6 = "\n".join([
    "20014860486000000000000000000099 02 40 00 01     eth0",
    "20014860486000000000000000008888 02 80 00 80     eth0",
    "20014860486000000000000000000077 02 80 00 a0     eth0",
    "fe800000000000009cceedfffee67340 02 40 20 80     eth0",
]) + "\n"


class HostV6Tests(unittest.TestCase):
    def setUp(self):
        self.proc = Path(tempfile.mkdtemp(prefix="relay-v6-")) / "if_inet6"
        self.proc.write_text(IF_INET6)
        real = Path

        def fake_path(p, *a):
            return self.proc if str(p) == "/proc/net/if_inet6" else real(p, *a)

        patch = mock.patch.object(app, "Path", side_effect=fake_path)
        patch.start()
        self.addCleanup(patch.stop)

    def test_autodetect_skips_temporary_and_deprecated(self):
        with mock.patch.object(app, "PUBLIC_HOST_V6", ""):
            self.assertEqual(app.current_host_v6(), "2001:4860:4860::8888")

    def test_env_overrides_and_off_disables(self):
        with mock.patch.object(app, "PUBLIC_HOST_V6", "[2001:db8::5]"):
            self.assertEqual(app.current_host_v6(), "2001:db8::5")
        with mock.patch.object(app, "PUBLIC_HOST_V6", "off"):
            self.assertIsNone(app.current_host_v6())

    def test_no_ipv6(self):
        self.proc.unlink()
        with mock.patch.object(app, "PUBLIC_HOST_V6", ""):
            self.assertIsNone(app.current_host_v6())


class ExitFamilyTests(unittest.TestCase):
    def test_direct_exit_is_ipv4_only(self):
        # Иначе на релее с IPv6 сайт с записью AAAA видит IPv6 релея, а панель
        # ждёт его IPv4: канарейка краснеет, хотя каскад исправен.
        config = app.build_config(make_creds(), NOW)
        direct = next(o for o in config["outbounds"] if o["tag"] == "direct")
        self.assertEqual(direct.get("settings", {}).get("domainStrategy"), "UseIPv4")


class DestCheckTests(unittest.TestCase):
    def test_broken_ipv6_does_not_reject_host(self):
        # xray и маршрутизатор SNI доходят до хоста по IPv4, поэтому нерабочий
        # IPv6 релея не повод браковать маскировку.
        with socket.socket() as listener, socket.socket() as closed:
            listener.bind(("127.0.0.1", 0))
            listener.listen(4)
            listener.settimeout(0.5)
            closed.bind(("127.0.0.1", 0))
            infos = [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", closed.getsockname()[1], 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", listener.getsockname()),
            ]
            with mock.patch.object(app.socket, "getaddrinfo", return_value=infos):
                app.check_dest("dual.example:443", timeout=0.3)
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                self.fail("до IPv4-адреса хоста проверка не дошла")
            conn.close()


class ClientKeyTests(unittest.TestCase):
    def test_v4_mapped_is_plain_ipv4(self):
        req = mock.Mock()
        req.client.host = "::ffff:203.0.113.5"
        self.assertEqual(app._client_key(req), "203.0.113.5")
        req.client.host = "2001:db8::1"
        self.assertEqual(app._client_key(req), "2001:db8::1")


@unittest.skipUnless(socket.has_ipv6, "IPv6 выключен")
class DualStackTests(unittest.TestCase):
    def test_accepts_ipv4_and_ipv6(self):
        sock = tls_serve.dual_stack_socket(0)
        if sock is None:
            self.skipTest("IPv6 на хосте недоступен")
        self.addCleanup(sock.close)
        sock.listen(4)
        port = sock.getsockname()[1]
        for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            with socket.socket(family, socket.SOCK_STREAM) as c:
                c.settimeout(2)
                c.connect((host, port))
                conn, _ = sock.accept()
                conn.close()


if __name__ == "__main__":
    unittest.main()
