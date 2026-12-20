"""
Фоновые циклы: ошибка прохода не роняет цикл и видна в логе контейнера.

Раньше исключение глоталось молча, и неработающая проверка IPv6 или
синхронизация с релеем выглядела как работающая.
"""
import contextlib
import io
import unittest
from unittest import mock

from app import cascade, cascade_sync, database, relay_ipv6, self_update


class _Stop:
    """Событие остановки: пропускает два прохода и завершает цикл."""

    def __init__(self):
        self.left = 3

    def is_set(self):
        return self.left <= 0

    def wait(self, _timeout=None):
        self.left -= 1
        return self.is_set()


class BackgroundErrorTests(unittest.TestCase):
    def test_error_is_logged_and_loop_survives(self):
        for module, loop in ((relay_ipv6, relay_ipv6.run), (cascade_sync, cascade_sync.run),
                             (cascade, cascade.supervise), (self_update, self_update.run)):
            with self.subTest(module.__name__):
                db = mock.MagicMock()
                db.query.side_effect = RuntimeError("проба сломалась")
                out = io.StringIO()
                with mock.patch.object(database, "SessionLocal", return_value=db), \
                        mock.patch.object(self_update, "check", side_effect=RuntimeError("проба сломалась")), \
                        contextlib.redirect_stdout(out):
                    loop(_Stop())
                self.assertGreaterEqual(out.getvalue().count("проба сломалась"), 2)


if __name__ == "__main__":
    unittest.main()
