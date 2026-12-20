"""
Связь панели с релеем по IPv6.

Зачем. Каскад и синхронизация ходят к релею по IPv4. Если у обоих серверов
есть IPv6, канал между ними можно вести по нему: это другой маршрут у
провайдеров и другой адрес для фильтров на пути. Но IPv6 у VPS ломается тихо:
адрес выдан в панели хостера, а на интерфейс не попал (DHCPv6 не ответил,
после переустановки netplan без него), и соединение просто не устанавливается.
Поэтому переключение на IPv6 здесь всегда идёт вместе с проверкой.

Режимы (server_config.cascade_ipv6):
  off  - как раньше, только IPv4.
  auto - IPv6, пока проверка проходит; не проходит - IPv4 и попытка починить.
  on   - только IPv6, даже если он не работает (для отладки и когда IPv4
         между серверами нельзя).

IPv6-адрес релея релей сообщает сам (поле host_v6 в /api/sync), для старого
релея его можно вписать руками. Подменяется он только в конфиге xray и в
запросе синхронизации: сохранённая ссылка vless:// остаётся с IPv4, на неё
опираются канарейка (ждёт выход с адреса релея) и откат на прежнюю версию.

Проверка раз в минуту: есть ли у хоста глобальный IPv6, есть ли маршрут по
умолчанию, открываются ли TCP-соединения к релею на порт VLESS и порт
синхронизации. Починка (server_config.ipv6_autofix) умеет одно: вернуть на
интерфейс адрес этого сервера, вписанный в настройках (server_config.host_ipv6),
- ровно та поломка, ради которой она написана. Контейнер работает в сети хоста
с NET_ADMIN, так что `ip -6 addr add` действует на сам хост. После
перезагрузки адрес возвращается этим же циклом в первую минуту; закрепить его
в netplan хоста умеет tools/noisefloor-ipv6.
"""
from __future__ import annotations

import ipaddress
import socket
import subprocess
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

MODES = ("off", "auto", "on")
CHECK_INTERVAL_SECONDS = 60
CONNECT_TIMEOUT_SECONDS = 4

PROC_IF_INET6 = Path("/proc/net/if_inet6")
PROC_IPV6_ROUTE = Path("/proc/net/ipv6_route")

# Флаги адреса из /proc/net/if_inet6 (include/uapi/linux/if_addr.h).
_IFA_F_DADFAILED = 0x08
_IFA_F_TENTATIVE = 0x40
_RTF_REJECT = 0x0200

_lock = threading.Lock()
_state: dict = {
    "checked_at": None,
    "host_addresses": [],
    "default_route": False,
    "relays": {},  # id релея -> {"address", "vless_ok", "sync_ok", "ok", "latency_ms", "error"}
    "repair": None,  # последняя попытка починки: {"at", "ok", "actions", "error"}
}


class Ipv6Error(ValueError):
    pass


def normalize_address(value: str) -> str:
    """Глобальный IPv6-адрес без скобок и префикса. Пустая строка - не задан."""
    text = (value or "").strip().split("/", 1)[0].strip("[]")
    if not text:
        return ""
    try:
        addr = ipaddress.IPv6Address(text)
    except ValueError as exc:
        raise Ipv6Error(f"«{value}» не IPv6-адрес") from exc
    if not addr.is_global:
        raise Ipv6Error(f"{addr} не глобальный адрес: нужен адрес, выданный хостером")
    return str(addr)


def mode(server) -> str:
    value = getattr(server, "cascade_ipv6", "off") or "off"
    return value if value in MODES else "off"


# --- состояние хоста ---

def host_addresses() -> list[dict]:
    """Глобальные IPv6-адреса хоста (без ULA, link-local и не прошедших DAD)."""
    try:
        lines = PROC_IF_INET6.read_text().splitlines()
    except OSError:
        return []
    found = []
    for line in lines:
        parts = line.split()
        if len(parts) < 6:
            continue
        raw, _idx, prefix, scope, flags, ifname = parts[:6]
        if scope != "00":
            continue
        if int(flags, 16) & (_IFA_F_DADFAILED | _IFA_F_TENTATIVE):
            continue
        addr = ipaddress.IPv6Address(int(raw, 16))
        if not addr.is_global:
            continue
        found.append({"address": str(addr), "prefix": int(prefix, 16), "interface": ifname})
    return found


def default_route() -> str | None:
    """Интерфейс маршрута IPv6 по умолчанию; None - маршрута нет."""
    try:
        lines = PROC_IPV6_ROUTE.read_text().splitlines()
    except OSError:
        return None
    for line in lines:
        parts = line.split()
        if len(parts) < 10:
            continue
        dest, dest_len, flags, ifname = parts[0], parts[1], int(parts[8], 16), parts[9]
        if dest == "0" * 32 and dest_len == "00" and ifname != "lo" and not flags & _RTF_REJECT:
            return ifname
    return None


def _ipv4_default_interface() -> str | None:
    try:
        lines = Path("/proc/net/route").read_text().splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        parts = line.split()
        if len(parts) > 2 and parts[1] == "00000000":
            return parts[0]
    return None


def tcp_check(address: str, port: int, timeout: float = CONNECT_TIMEOUT_SECONDS) -> tuple[bool, float | None, str | None]:
    started = time.monotonic()
    try:
        with socket.create_connection((address, port), timeout=timeout):
            pass
    except OSError as exc:
        return False, None, exc.strerror or str(exc)
    return True, round((time.monotonic() - started) * 1000, 1), None


# --- релеи ---

def _vless_port(relay) -> int | None:
    from . import cascade

    try:
        return int(cascade.parse_vless_url(relay.vless_url or "")["port"])
    except (cascade.VlessParseError, KeyError, TypeError, ValueError):
        return None


def _sync_port(relay) -> int | None:
    base = (relay.sync_url or "").strip()
    if not base:
        return None
    if "://" not in base:
        base = "https://" + base
    try:
        return urllib.parse.urlparse(base).port or 443
    except ValueError:
        return None


def check_relay(relay) -> dict:
    address = (relay.ipv6 or "").strip()
    result = {"address": address or None, "vless_ok": None, "sync_ok": None,
              "ok": False, "latency_ms": None, "error": None}
    if not address:
        result["error"] = "IPv6-адрес релея неизвестен"
        return result
    errors = []
    for key, port in (("vless_ok", _vless_port(relay)), ("sync_ok", _sync_port(relay))):
        if port is None:
            continue
        ok, ms, err = tcp_check(address, port)
        result[key] = ok
        if ok and result["latency_ms"] is None:
            result["latency_ms"] = ms
        if not ok:
            errors.append(f"[{address}]:{port} - {err}")
    checked = [v for v in (result["vless_ok"], result["sync_ok"]) if v is not None]
    result["ok"] = bool(checked) and all(checked)
    if errors:
        result["error"] = "; ".join(errors)
    elif not checked:
        result["error"] = "у релея нет ни ссылки, ни адреса синхронизации - проверять нечего"
    return result


def use_ipv6(server, relay) -> bool:
    """Идти к этому релею по IPv6 прямо сейчас."""
    m = mode(server)
    if m == "off" or not (getattr(relay, "ipv6", "") or "").strip():
        return False
    if m == "on":
        return True
    with _lock:
        return bool(_state["relays"].get(relay.id, {}).get("ok"))


def swap_host(vless_url: str, address: str) -> str:
    """Ссылка vless:// с другим адресом, всё остальное как было."""
    parsed = urllib.parse.urlsplit(vless_url)
    userinfo, _, _ = parsed.netloc.rpartition("@")
    netloc = f"{userinfo}@[{address}]:{parsed.port}"
    return urllib.parse.urlunsplit(parsed._replace(netloc=netloc))


def xray_url(server, relay) -> str:
    url = (relay.vless_url or "").strip()
    if not url or not use_ipv6(server, relay):
        return url
    try:
        return swap_host(url, relay.ipv6.strip())
    except ValueError:
        return url


def sync_connect_host(server, relay) -> str | None:
    return relay.ipv6.strip() if use_ipv6(server, relay) else None


# --- проверка и починка ---

def _decision(server) -> tuple:
    return tuple((r.id, use_ipv6(server, r)) for r in getattr(server, "relays", []) or [])


def check(server) -> dict:
    hosts = host_addresses()
    route = default_route()
    results = {}
    if mode(server) != "off":
        for relay in getattr(server, "relays", []) or []:
            results[relay.id] = check_relay(relay)
    with _lock:
        _state.update(
            checked_at=datetime.now(timezone.utc),
            host_addresses=hosts,
            default_route=route is not None,
            relays=results,
        )
        return dict(_state)


def problems(server, state: dict | None = None) -> list[str]:
    """Что мешает IPv6 на этой стороне, человеческим языком."""
    state = state or status()
    found = []
    own = (getattr(server, "host_ipv6", "") or "").strip()
    addresses = [a["address"] for a in state["host_addresses"]]
    if not addresses:
        found.append("у этого сервера нет глобального IPv6-адреса")
    elif own and own not in addresses:
        found.append(f"адреса {own} нет на интерфейсе (есть {', '.join(addresses)})")
    if not state["default_route"]:
        found.append("нет маршрута IPv6 по умолчанию")
    for relay in getattr(server, "relays", []) or []:
        info = state["relays"].get(relay.id)
        if info and not info["ok"] and info.get("error"):
            found.append(info["error"])
    return found


def repair(server) -> dict:
    """Вернуть на интерфейс адрес этого сервера. Ничего не трогает, если адрес
    в настройках не вписан или уже стоит."""
    own = (getattr(server, "host_ipv6", "") or "").strip()
    result = {"at": datetime.now(timezone.utc), "ok": True, "actions": [], "error": None}
    if not own:
        result.update(ok=False, error="адрес этого сервера в настройках не вписан - чинить нечем")
    elif own not in [a["address"] for a in host_addresses()]:
        iface = default_route() or _ipv4_default_interface()
        if not iface:
            result.update(ok=False, error="не найден внешний интерфейс")
        else:
            cmd = ["ip", "-6", "addr", "add", f"{own}/128", "dev", iface]
            try:
                done = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            except (OSError, subprocess.SubprocessError) as exc:
                result.update(ok=False, error=f"{' '.join(cmd)}: {exc}")
            else:
                if done.returncode != 0 and "File exists" not in done.stderr:
                    result.update(ok=False, error=f"{' '.join(cmd)}: {done.stderr.strip()}")
                else:
                    result["actions"].append(f"добавлен адрес {own}/128 на {iface}")
    with _lock:
        _state["repair"] = result
    return result


def status() -> dict:
    with _lock:
        return {**_state, "relays": dict(_state["relays"])}


def refresh(server, force_repair: bool = False) -> dict:
    """Проверить; при поломке и включённой починке (или по кнопке) починить и
    проверить снова. xray не трогает."""
    state = check(server)
    wants = force_repair or (mode(server) != "off" and getattr(server, "ipv6_autofix", True))
    if wants and problems(server, state):
        fixed = repair(server)
        if fixed["actions"]:
            time.sleep(2)  # DAD: адрес несколько секунд в состоянии tentative
            state = check(server)
    return state


def check_and_fix(db, force_repair: bool = False) -> bool:
    """Один проход refresh, при смене решения - пересборка xray. True, если
    xray пересобран."""
    from . import cascade
    from .config_sync import apply_lock, get_server

    server = get_server(db)
    before = _decision(server)
    refresh(server, force_repair)
    if _decision(server) == before or not server.cascade_enabled:
        return False
    with apply_lock:
        error = cascade.sync(server)
    if error:
        server.cascade_last_error = error
        db.add(server)
        db.commit()
    return True


def run(stop_event: threading.Event) -> None:
    from .database import SessionLocal

    # Первый проход сразу: в режиме auto без него xray до минуты ходил бы по IPv4.
    while True:
        db = SessionLocal()
        try:
            check_and_fix(db)
        except Exception as exc:  # фоновая проверка не имеет права ронять панель
            print(f"[relay-ipv6] ошибка проверки: {exc}")
        finally:
            db.close()
        if stop_event.wait(CHECK_INTERVAL_SECONDS):
            return
