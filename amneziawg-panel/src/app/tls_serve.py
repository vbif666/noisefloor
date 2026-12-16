"""Запуск uvicorn по HTTPS с продлением сертификата на лету.

    python -m app.tls_serve (в релее: python -m tls_serve) МОДУЛЬ:APP ХОСТ ПОРТ КАТАЛОГ_TLS

Перед стартом и потом раз в TLS_CHECK_SECONDS (по умолчанию 6 часов) вызывает
tls-cert: тот перевыпускает сертификат, когда до конца срока осталось меньше
TLS_RENEW_DAYS. Новый сертификат подгружается в уже работающий SSL-контекст -
процесс не перезапускается, поэтому VPN и xray ничего не замечают, а новые
HTTPS-соединения сразу получают свежий сертификат.

Этот файл одинаковый в amneziawg-panel и vless-reality - правьте оба.
"""
import os
import socket
import subprocess
import sys
import threading
from pathlib import Path

import uvicorn

TLS_CERT_SCRIPT = os.environ.get("TLS_CERT_SCRIPT", "/usr/local/bin/tls-cert")
CHECK_SECONDS = max(60, int(os.environ.get("TLS_CHECK_SECONDS", str(6 * 3600))))


def _log(message: str) -> None:
    print(f"[tls] {message}", flush=True)


def ensure_cert(tls_dir: str) -> None:
    """Выпускает или перевыпускает сертификат, если пора. Ошибку не скрывает."""
    result = subprocess.run(
        ["sh", TLS_CERT_SCRIPT, tls_dir],
        capture_output=True, text=True, timeout=60,
    )
    for line in (result.stdout + result.stderr).splitlines():
        if line.strip():
            print(line, flush=True)
    if result.returncode != 0:
        raise RuntimeError(f"tls-cert завершился с кодом {result.returncode}")


def _stamp(path: Path) -> tuple[int, int]:
    st = path.stat()
    return st.st_mtime_ns, st.st_size


def reload_if_changed(config: uvicorn.Config, cert: Path, key: Path,
                      last: tuple[int, int]) -> tuple[int, int]:
    """Если файл сертификата сменился - подгружает его в работающий контекст."""
    current = _stamp(cert)
    if current == last:
        return last
    context = getattr(config, "ssl", None)
    if context is None:
        # Сервер ещё не поднял SSL - подхватит файл сам при старте.
        return current
    context.load_cert_chain(str(cert), str(key))
    _log("новый сертификат подгружен без перезапуска")
    return current


def _watch(config: uvicorn.Config, tls_dir: str, stop: threading.Event) -> None:
    cert = Path(tls_dir) / "cert.pem"
    key = Path(tls_dir) / "key.pem"
    last = _stamp(cert)
    while not stop.wait(CHECK_SECONDS):
        try:
            ensure_cert(tls_dir)
            last = reload_if_changed(config, cert, key, last)
        except Exception as exc:  # noqa: BLE001 - продление не должно ронять панель
            _log(f"проверка сертификата не удалась: {exc}; повторю через {CHECK_SECONDS} с")


def dual_stack_socket(port: int) -> socket.socket | None:
    """Сокет на [::] и 0.0.0.0 сразу. None, если IPv6 на хосте выключен: тогда
    слушаем, как раньше, только IPv4."""
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    except OSError:
        return None
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Явно, а не по sysctl bindv6only: при 1 IPv4 перестал бы доходить.
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind(("::", port))
    except OSError:
        sock.close()
        return None
    sock.set_inheritable(True)
    return sock


def main(argv: list[str]) -> None:
    if len(argv) != 4:
        sys.exit("использование: tls_serve МОДУЛЬ:APP ХОСТ ПОРТ КАТАЛОГ_TLS")
    app, host, port, tls_dir = argv
    ensure_cert(tls_dir)
    # ХОСТ "::" - IPv4 и IPv6 одним сокетом (релей: панель соседнего сервера
    # может ходить к нему по IPv6), с откатом на 0.0.0.0 без IPv6.
    sockets = None
    if host == "::":
        sock = dual_stack_socket(int(port))
        if sock is None:
            _log("IPv6 недоступен, слушаю только IPv4")
            host = "0.0.0.0"
        else:
            sockets = [sock]
    config = uvicorn.Config(
        app, host=host, port=int(port),
        ssl_keyfile=str(Path(tls_dir) / "key.pem"),
        ssl_certfile=str(Path(tls_dir) / "cert.pem"),
    )
    server = uvicorn.Server(config)
    stop = threading.Event()
    threading.Thread(target=_watch, args=(config, tls_dir, stop),
                     name="tls-renew", daemon=True).start()
    try:
        server.run(sockets=sockets)
    finally:
        stop.set()


if __name__ == "__main__":
    main(sys.argv[1:])
