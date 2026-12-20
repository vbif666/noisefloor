"""
VLESS + Reality (Xray-core) - self-provisioning endpoint with a small admin panel.

On first start:
  - generates a Reality x25519 keypair, a client UUID and a short id
  - generates an admin password (unless ADMIN_PASSWORD is set) and writes it
    to /data/INITIAL_ADMIN_PASSWORD.txt
  - writes /data/creds.json (persisted via volume)
  - renders /data/xray-config.json (with a local Stats API inbound)
  - starts the official `xray` binary as a child process
  - tails the xray access log to detect client handshakes
  - polls the local Xray Stats API to report live traffic

Web UI (PANEL_PORT, default 8001), HTTPS only, login form + session cookie:
  GET  /              - status page: vless:// link, QR code, traffic, settings, restart
  GET  /api/status     - JSON status
  GET  /api/qr.png     - QR code of the current vless:// link
  POST /api/settings   - update SNI / camouflage dest (restarts xray, not the container)
  GET  /api/rotation   - rotation state: pool, next switch, history
  POST /api/rotation   - save rotation settings (enabled / schedule / pool)
  POST /api/rotation/now   - switch to a random pool host right now
  POST /api/rotation/check - probe every pool host, report which are usable
  POST /api/restart    - restart the whole container (relies on `restart: unless-stopped`)
"""
import base64
import hashlib
import hmac
import html
import io
import json
import os
import random
import re
import secrets
import signal
import socket
import ssl
import subprocess
import threading
import time
import uuid
from contextlib import asynccontextmanager, contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote
from zoneinfo import ZoneInfo

from fastapi import Depends, FastAPI, Form, HTTPException, Request, status

import notify
import selfcheck
import self_update
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
import qrcode

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
CREDS_FILE = DATA_DIR / "creds.json"
CONFIG_FILE = DATA_DIR / "xray-config.json"
ADMIN_PW_FILE = DATA_DIR / "INITIAL_ADMIN_PASSWORD.txt"
# Лог лежит в volume, а не в слое контейнера: раньше он жил в
# /var/log/xray и обнулялся при каждом пересоздании контейнера, то есть
# разбирать вчерашний инцидент было уже нечем. Заодно теперь он попадает
# в резервные копии.
LOG_DIR = DATA_DIR / "logs"
ACCESS_LOG = LOG_DIR / "xray-access.log"


def build_info() -> dict:
    """Кто этот образ: версия, коммит и дата зашиты при сборке
    (см. Dockerfile). Без штампа — «dev»."""
    return {
        "version": os.environ.get("NOISEFLOOR_VERSION") or "dev",
        "sha": os.environ.get("NOISEFLOOR_BUILD_SHA") or "unknown",
        "date": os.environ.get("NOISEFLOOR_BUILD_DATE") or "unknown",
    }
# Ротации у xray нет, а пишет он строку на каждое соединение — без
# ограничения файл со временем съедает диск.
ACCESS_LOG_MAX_BYTES = 20 * 1024 * 1024
ACCESS_LOG_CHECK_SECONDS = 60
XRAY_BIN = os.environ.get("XRAY_BIN", "/usr/local/bin/xray")
# Локальный SNI-маршрутизатор, см. раздел sni router.
NGINX_BIN = os.environ.get("NGINX_BIN", "/usr/sbin/nginx")
NGINX_STREAM_MODULE = "/usr/lib/nginx/modules/ngx_stream_module.so"
SNI_ROUTER_PORT = int(os.environ.get("SNI_ROUTER_PORT", "18443"))
SNI_ROUTER_CONF = DATA_DIR / "sni-router.conf"
STATS_API_ADDR = "127.0.0.1:10085"

# Только 443. Замерено на живом плече RU -> NL (2026-09-14): REALITY на
# 8443 — от 4 до 20 % соединений молча закапывались DPI после первого
# сегмента ClientHello (в обе стороны, без RST), тот же клиент на 443 —
# 0 из 150. Обычный curl-TLS на 8443 проходил: триггер именно
# «браузерный ClientHello на нестандартном порту». Движок предупреждает
# о том же при старте. Если 443 занят — освобождайте 443, а не релей.
VLESS_PORT = int(os.environ.get("VLESS_PORT", "443"))
# Порт из окружения — воля оператора и действует на уже развёрнутом релее
# тоже, а не только при первом запуске: иначе установки с прежним
# умолчанием 8443 остались бы на нём навсегда, и переезд на 443 требовал бы
# ручной правки creds.json.
VLESS_PORT_EXPLICIT = "VLESS_PORT" in os.environ
PANEL_PORT = int(os.environ.get("PANEL_PORT", "8001"))
# dl.google.com, not www.microsoft.com: REALITY has a known upstream bug
# (XTLS/Xray-core #6356) where a stolen Certificate record >8192 bytes gets
# rejected as an invalid connection - some www.microsoft.com CDN edges
# (OCSP-stapled ones) trip it, dl.google.com doesn't. Keep this default
# working out of the box instead of pointing new deployments at a known trap.
DEFAULT_REALITY_DEST = os.environ.get("REALITY_DEST") or "dl.google.com:443"
DEFAULT_REALITY_SNI = os.environ.get("REALITY_SNI") or DEFAULT_REALITY_DEST.split(":")[0]
# Ротация маскировки. Один и тот же SNI на одном и том же адресе месяцами —
# устойчивая примета; пул хостов и смена по расписанию её размывают. Пул
# по умолчанию собран из хостов, которые прошли check_dest() с этого же
# сервера (TLS 1.3, h2, короткая цепочка сертификатов, БЛИЗКО к серверу —
# см. DEST_MAX_HANDSHAKE_MS) и выглядят естественно в трафике обычного
# пользователя: CDN, магазины техники, облака.
#
# Близость — не косметика. REALITY-сервер на КАЖДЫЙ ClientHello сам идёт к
# dest за настоящим ответом сервера, и клиент ждёт этот поход целиком:
# рукопожатие клиента стоит 2 RTT до релея плюс TCP+TLS от релея до dest.
# Замер на живом каскаде (RTT 43 мс до релея): с www.samsung.com (127 мс от
# релея) рукопожатие занимало 239 мс, с dl.google.com (7 мс) — 130 мс. Это
# платится на каждое новое TCP-соединение браузера, а не один раз.
ROTATION_DEFAULT_POOL = [
    "dl.google.com",
    "www.gstatic.com",
    "www.google.com",
    "aws.amazon.com",
    "www.asus.com",
    "www.logitech.com",
    "www.nikon.com",
    "www.canon.com",
    "www.kpn.com",
]
ROTATION_DEFAULT_HOURS = 4
ROTATION_MODES = ("interval", "daily")
ROTATION_DAILY_PERIODS = ("24", "48")
ROTATION_DEFAULT_TZ = "Europe/Moscow"
ROTATION_SCHEDULE_FIELDS = ("mode", "interval_hours", "period_hours", "at_time", "tz")
_HHMM_RE = re.compile(r"([01]\d|2[0-3]):[0-5]\d")
ROTATION_CHECK_SECONDS = 15
# Через сколько секунд после ответа перезапускать xray, если смену конфига
# попросили из веб-интерфейса. Браузер администратора часто сам ходит
# через этот релей (каскад с первого сервера): перезапуск прямо внутри
# запроса рвал соединение раньше, чем уходил ответ, - браузер оставался
# на POST-адресе с ERR_CACHE_MISS.
XRAY_RESTART_DEFER_SECONDS = 1.5
ROTATION_HISTORY_MAX = 30
# Если объявленный момент смены проспали дольше этого (контейнер лежал) —
# не переключаемся задним числом, а объявляем новый момент: панель на
# первом сервере ждёт смену в объявленное время, а не когда придётся.
ROTATION_MISSED_SECONDS = 120
# Если смена не удалась (ни один хост не прошёл проверку), следующую
# попытку назначаем не через полный интервал, а скоро: причина обычно
# минутная — сеть или сама машина моргнули, и через четыре часа об этом
# уже никто не вспомнит, а релей всё это время сидит на случайном хосте.
ROTATION_RETRY_SECONDS = 10 * 60
# REALITY отвергает Certificate длиннее 8192 байт (XTLS/Xray-core #6356).
# Берём запас: у CDN размер плавает от узла к узлу — www.microsoft.com
# отдавал то 7.9, то 8.3 КБ в зависимости от того, куда попал запрос.
CERT_RECORD_LIMIT = 7600
DEST_CHECK_TIMEOUT = 6.0
# Бюджет на TCP+TLS от релея до dest (без DNS). Хост дальше этого в
# ротацию не берётся, даже если формально годен: его задержку получает
# каждое соединение каждого клиента (см. комментарий к пулу). 50 мс —
# в два с лишним раза больше, чем у хостов пула по умолчанию из
# Амстердама, и заведомо меньше, чем у «далёких» CDN-узлов (90-130 мс).
DEST_MAX_HANDSHAKE_MS = int(os.environ.get("DEST_MAX_HANDSHAKE_MS", "50"))
# Замер делается дважды, берётся лучший: одиночный всплеск на пути не
# должен выбрасывать хороший хост из ротации.
DEST_CHECK_ATTEMPTS = 3
# После смены прежний SNI ещё принимается: панель на первом сервере узнаёт
# о смене не мгновенно (опрос раз в пять минут, а ручная смена и вовсе не
# объявляется), и без этого окна каскад лежал бы до её опроса. Проверено
# на живом xray: авторизованный клиент со старым SNI из serverNames
# проходит при новом dest, без него — нет.
SNI_GRACE_SECONDS = 15 * 60
PUBLIC_HOST = os.environ.get("PUBLIC_HOST", "")
# IPv6 релея для панели соседнего сервера: она может ходить сюда по IPv6.
# Пусто - берём глобальный адрес с интерфейса (контейнер в сети хоста);
# "off" - не сообщать.
PUBLIC_HOST_V6 = os.environ.get("PUBLIC_HOST_V6", "")
LABEL = os.environ.get("LABEL", "vless-reality")
# Имя переменной единое с панелью — ADMIN_USERNAME. Прежнее ADMIN_USER
# оставлено синонимом, чтобы не сломать уже развёрнутые инсталляции:
# два родственных сервиса с разными именами одной и той же настройки —
# лишний повод ошибиться при развёртывании.
ADMIN_USER = os.environ.get("ADMIN_USERNAME") or os.environ.get("ADMIN_USER") or "admin"
# Cosmetic-only page identity - deliberately generic so the browser tab /
# title doesn't reveal this is a VPN endpoint. Does not affect the vless://
# link (that still uses LABEL).
APP_NAME = os.environ.get("APP_NAME", "NOISEFLOOR")
APP_CODENAME = os.environ.get("APP_CODENAME", "Relay-01")

DATA_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)

HISTORY_INTERVAL = 5  # seconds, matches poll_stats sleep
HISTORY_MAX = 1080  # 1080 * 5s = 1.5h of samples kept in memory

state = {
    "started_at": datetime.now(timezone.utc).isoformat(),
    "connected": False,
    "last_connect": None,
    "last_client_ip": None,
    "connect_count": 0,
    "xray_running": False,
    "config_error": None,
    "router_error": None,
    "traffic_uplink": 0,
    "traffic_downlink": 0,
    "traffic_active": False,
    "traffic_checked_at": None,
}
traffic_history: list[dict] = []
state_lock = threading.Lock()

# ---------------------------------------------------------------- auth ----

def get_admin_password() -> str:
    if ADMIN_PW_FILE.exists():
        return ADMIN_PW_FILE.read_text().strip()
    pw = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(12)
    ADMIN_PW_FILE.write_text(pw + "\n")
    try:
        ADMIN_PW_FILE.chmod(0o600)
    except Exception:
        pass
    return pw


ADMIN_PASSWORD = get_admin_password()

# Вход по логину и паролю через форму, дальше - подписанная cookie сессии.
# Basic-авторизации нет: браузер держит её до закрытия, выйти нельзя, а
# пароль уходит с каждым запросом.
SESSION_COOKIE = "nf_relay_session"
SESSION_TTL_SECONDS = 12 * 3600
SESSION_SECRET_FILE = DATA_DIR / "session_secret"
LOGIN_PATH = "/login"
LOGOUT_PATH = "/logout"
LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 300
_failed_logins: dict[str, list[float]] = {}
_failed_lock = threading.Lock()


def _session_secret() -> bytes:
    try:
        value = SESSION_SECRET_FILE.read_text().strip()
        if value:
            return value.encode()
    except FileNotFoundError:
        pass
    value = secrets.token_hex(32)
    SESSION_SECRET_FILE.write_text(value + "\n")
    try:
        SESSION_SECRET_FILE.chmod(0o600)
    except Exception:
        pass
    return value.encode()


SESSION_SECRET = _session_secret()


def _sign(payload: str) -> str:
    # В подпись входит пароль: сменили пароль - старые сессии недействительны.
    key = SESSION_SECRET + b"|" + ADMIN_PASSWORD.encode()
    return hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()


def make_session() -> str:
    payload = f"{ADMIN_USER}|{int(time.time()) + SESSION_TTL_SECONDS}|{secrets.token_hex(8)}"
    return base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=") + "." + _sign(payload)


def session_valid(cookie: str | None) -> bool:
    if not cookie or "." not in cookie:
        return False
    body, _, sig = cookie.rpartition(".")
    try:
        payload = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode()
    except Exception:
        return False
    if not secrets.compare_digest(sig, _sign(payload)):
        return False
    user, _, rest = payload.partition("|")
    expires, _, _ = rest.partition("|")
    try:
        return user == ADMIN_USER and int(expires) > time.time()
    except ValueError:
        return False


def _client_key(request: Request) -> str:
    host = request.client.host if request.client else "?"
    # Сокет слушает IPv4 и IPv6 сразу: IPv4-клиент приходит как ::ffff:a.b.c.d.
    return host[7:] if host.startswith("::ffff:") else host


def login_blocked(request: Request) -> int:
    """Секунд до разблокировки, 0 - можно пробовать."""
    now = time.monotonic()
    with _failed_lock:
        attempts = [t for t in _failed_logins.get(_client_key(request), []) if now - t < LOGIN_WINDOW_SECONDS]
        _failed_logins[_client_key(request)] = attempts
        if len(attempts) >= LOGIN_MAX_ATTEMPTS:
            return int(LOGIN_WINDOW_SECONDS - (now - attempts[0])) + 1
    return 0


def register_failed_login(request: Request) -> None:
    with _failed_lock:
        _failed_logins.setdefault(_client_key(request), []).append(time.monotonic())


def credentials_ok(username: str, password: str) -> bool:
    user_ok = secrets.compare_digest(username.encode(), ADMIN_USER.encode())
    pass_ok = secrets.compare_digest(password.encode(), ADMIN_PASSWORD.encode())
    return user_ok and pass_ok

SYNC_PATH = "/api/sync"
# Здоровье без авторизации: его спрашивают Docker (HEALTHCHECK) и хостовый
# агент обновлений, у которых пароля нет. Ничего секретного не отдаёт.
HEALTH_PATH = "/api/health"


def _sync_token() -> str:
    try:
        return json.loads(CREDS_FILE.read_text()).get("sync_token", "")
    except Exception:
        return ""


def _authorise_sync(request) -> str:
    """Синхронизация ходит с токеном: у панели на соседнем сервере нет и не
    должно быть пароля администратора от этого релея."""
    expected = _sync_token()
    header = request.headers.get("authorization", "")
    presented = ""
    if header.lower().startswith("bearer "):
        presented = header[7:].strip()
    else:
        presented = request.headers.get("x-sync-token", "").strip()

    if not expected or not presented or not secrets.compare_digest(presented, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверный токен синхронизации",
        )
    return "sync"


def check_auth(request: Request):
    path = request.url.path
    if path == SYNC_PATH:
        return _authorise_sync(request)
    if path in (HEALTH_PATH, LOGIN_PATH, LOGOUT_PATH):
        return "public"
    if session_valid(request.cookies.get(SESSION_COOKIE)):
        return ADMIN_USER
    if path.startswith("/api/"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Требуется вход")
    # Страницу без сессии отправляем на форму входа.
    raise HTTPException(status_code=status.HTTP_303_SEE_OTHER, headers={"Location": LOGIN_PATH})


# ------------------------------------------------------------ provision ----

def run_x25519(command: str = "x25519") -> dict:
    out = subprocess.run([XRAY_BIN, command], capture_output=True, text=True, check=True).stdout
    values = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            k = re.sub(r"\(.*?\)", "", k).strip().lower().replace(" ", "")
            values[k] = v.strip()
    priv = values.get("privatekey") or values.get("private")
    pub = values.get("publickey") or values.get("password") or values.get("public")
    if not priv or not pub:
        raise RuntimeError(f"could not parse `xray {command}` output:\n{out}")
    return {"private_key": priv, "public_key": pub}


def provision() -> dict:
    if CREDS_FILE.exists():
        creds = json.loads(CREDS_FILE.read_text())
        # backfill defaults if the file predates a field
        creds.setdefault("dest", DEFAULT_REALITY_DEST)
        creds.setdefault("sni", DEFAULT_REALITY_SNI)
        creds.setdefault("vless_port", VLESS_PORT)
        if VLESS_PORT_EXPLICIT and creds["vless_port"] != VLESS_PORT:
            creds["vless_port"] = VLESS_PORT
            save_creds(creds)
        creds.setdefault("rotation", rotation_defaults())
        # Токен появился позже — дописываем его уже развёрнутым релеям,
        # чтобы синхронизация заработала без пересоздания ключей.
        if not creds.get("sync_token"):
            creds["sync_token"] = secrets.token_urlsafe(32)
            save_creds(creds)
        return creds
    keys = run_x25519()
    creds = {
        "uuid": str(uuid.uuid4()),
        "short_id": secrets.token_hex(8),
        "private_key": keys["private_key"],
        "public_key": keys["public_key"],
        "dest": DEFAULT_REALITY_DEST,
        "sni": DEFAULT_REALITY_SNI,
        "vless_port": VLESS_PORT,
        "rotation": rotation_defaults(),
        # Секрет для синхронизации: по нему панель на соседнем сервере
        # забирает актуальные параметры подключения и сама подстраивается
        # под них. Отдельный от пароля администратора — панели-клиенту
        # незачем иметь полный доступ к этому релею.
        "sync_token": secrets.token_urlsafe(32),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    save_creds(creds)
    return creds


def save_creds(creds: dict) -> None:
    CREDS_FILE.write_text(json.dumps(creds, indent=2))


def _grace_entries(creds: dict, now: datetime) -> list[dict]:
    """Прежние SNI, окно которых ещё не истекло."""
    alive = []
    for item in creds.get("sni_grace") or []:
        try:
            until = datetime.fromisoformat(item["until"])
        except (KeyError, TypeError, ValueError):
            continue
        if until > now and item.get("sni"):
            alive.append(item)
    return alive


def active_server_names(creds: dict, now: datetime | None = None) -> list[str]:
    """Текущий SNI плюс прежние, пока их окно не истекло. Порядок важен:
    первым идёт текущий — его отдаёт /api/sync и ссылка."""
    now = now or datetime.now(timezone.utc)
    names = [creds["sni"]]
    for item in _grace_entries(creds, now):
        if item["sni"] not in names:
            names.append(item["sni"])
    return names


def router_routes(creds: dict, now: datetime | None = None) -> dict[str, str]:
    """SNI -> куда вести. Пусто при выключенной ротации: с одним хостом
    маршрутизатор не нужен, и конфиг xray остаётся прежним."""
    rot = get_rotation(creds)
    if not rot["enabled"]:
        return {}
    routes = {host: f"{host}:443" for host in rot["pool"]}
    for name in active_server_names(creds, now):
        routes.setdefault(name, f"{name}:443")
    routes[creds["sni"]] = creds["dest"]
    return routes


def build_config(creds: dict, now: datetime | None = None) -> dict:
    # С маршрутизатором ротация не меняет ни dest, ни serverNames, а значит и
    # конфиг: смена SNI обходится без перезапуска xray.
    routes = router_routes(creds, now) if router_up else {}
    config = {
        "log": {"loglevel": "warning", "access": str(ACCESS_LOG)},
        "stats": {},
        "api": {"tag": "api", "services": ["StatsService"]},
        "policy": {
            # Таймауты выставлены явно: connIdle 300 по умолчанию закрывает
            # всё, что молчит пять минут (ssh, imap, вебсокеты мессенджеров).
            # uplinkOnly / downlinkOnly — таймеры БЕЗДЕЙСТВИЯ второй половины
            # соединения после закрытия первой; пока данные идут, они
            # продлеваются. Щедрее умолчаний (2/5), потому что плечо двойное.
            #
            # 0 здесь ЗАПРЕЩЁН: SetTimeout(0) в движке — это finish()
            # немедленно, соединение убивается по первому же FIN от сайта,
            # недоставленный хвост ответа выбрасывается, клиент получает RST
            # (в браузере на macOS — ERR_SOCKET_NOT_CONNECTED). Так и было
            # с 2026-09-10 по 2026-09-14. Те же значения стоят на входе
            # каскада в панели — плечо одно, и таймауты на его концах
            # расходиться не должны.
            "levels": {"0": {
                "statsUserUplink": True,
                "statsUserDownlink": True,
                "handshake": 8,
                "connIdle": 900,
                "uplinkOnly": 5,
                "downlinkOnly": 10,
            }},
            "system": {"statsInboundUplink": True, "statsInboundDownlink": True},
        },
        "inbounds": [
            {
                "listen": "0.0.0.0",
                "port": creds["vless_port"],
                "protocol": "vless",
                "tag": "vless-in",
                "settings": {
                    "clients": [
                        {"id": creds["uuid"], "flow": "xtls-rprx-vision", "email": "client1"}
                    ],
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "show": False,
                        "dest": f"127.0.0.1:{SNI_ROUTER_PORT}" if routes else creds["dest"],
                        "xver": 0,
                        "serverNames": sorted(routes) if routes else active_server_names(creds, now),
                        "privateKey": creds["private_key"],
                        "shortIds": [creds["short_id"]],
                    },
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            },
            {
                "listen": "127.0.0.1",
                "port": 10085,
                "protocol": "dokodemo-door",
                "tag": "api-in",
                "settings": {"address": "127.0.0.1"},
            },
        ],
        "outbounds": [
            # Только IPv4: сниффинг отдаёт сюда имя, и на релее с IPv6 сайт с
            # AAAA иначе увидел бы IPv6 релея вместо адреса, который ждёт панель.
            # Имя при этом разрешает встроенный DNS xray (с WARP это DoH).
            {"protocol": "freedom", "tag": "direct", "settings": {"domainStrategy": "UseIPv4"}},
            {"protocol": "blackhole", "tag": "block"},
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}
            ]
        },
    }
    w_inbounds, w_outbounds, w_rules = warp_xray_parts(creds)
    w_dns, w_dns_outbounds, w_dns_rules = warp_dns_parts(creds)
    config["inbounds"].extend(w_inbounds)
    config["outbounds"].extend(w_outbounds + w_dns_outbounds)
    # DNS-правила раньше доменных: UDP 53 клиентов перехватывается первым.
    config["routing"]["rules"].extend(w_dns_rules + w_rules)
    if w_dns:
        config["dns"] = w_dns
    return config


def render_config(creds: dict, now: datetime | None = None) -> None:
    CONFIG_FILE.write_text(json.dumps(build_config(creds, now), indent=2))


class ConfigError(Exception):
    """xray не принял новый конфиг. Работающий процесс не тронут."""


def _xray_test(path: Path) -> str | None:
    """Текст ошибки, если xray не принимает конфиг."""
    try:
        out = subprocess.run([XRAY_BIN, "run", "-test", "-c", str(path)],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        return str(exc)
    if out.returncode == 0:
        return None
    return (out.stdout + out.stderr).strip()[-300:] or f"код {out.returncode}"


def _config_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def prepare_config(creds: dict, now: datetime | None = None) -> str | None:
    """Новый конфиг, уже проверенный xray, или None, если он совпал с тем, на
    котором работает процесс: перезапуск рвёт все соединения разом, делать его
    без причины нельзя. ConfigError: конфиг негодный."""
    text = json.dumps(build_config(creds, now), indent=2)
    running = xray_proc is not None and xray_proc.poll() is None
    if running and _config_hash(text) == _running_config_hash:
        with state_lock:
            state["config_error"] = None
        return None
    candidate = CONFIG_FILE.with_name(CONFIG_FILE.stem + ".new.json")
    candidate.write_text(text)
    try:
        error = _xray_test(candidate)
    finally:
        candidate.unlink(missing_ok=True)
    with state_lock:
        state["config_error"] = error
    if error:
        raise ConfigError(error)
    return text


def install_config(text: str) -> None:
    global _running_config_hash
    # Перезапуск может быть отложен: до него процесс уже не считается актуальным.
    _running_config_hash = None
    tmp = CONFIG_FILE.with_suffix(".tmp")
    tmp.write_text(text)
    tmp.replace(CONFIG_FILE)
    restart_xray()


def apply_config(creds: dict, now: datetime | None = None) -> bool:
    """Привести xray к настройкам. True, если понадобился перезапуск."""
    sync_router(creds, now)
    text = prepare_config(creds, now)
    if text is None:
        return False
    install_config(text)
    return True


def build_vless_url(creds: dict, host: str) -> str:
    params = {
        "type": "tcp",
        "security": "reality",
        "pbk": creds["public_key"],
        "fp": "chrome",
        "sni": creds["sni"],
        "sid": creds["short_id"],
        "flow": "xtls-rprx-vision",
    }
    query = "&".join(f"{k}={quote(str(v))}" for k, v in params.items())
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"  # IPv6 в URL — только в скобках
    return f"vless://{creds['uuid']}@{host}:{creds['vless_port']}?{query}#{quote(LABEL)}"


# ----------------------------------------------------------- rotation ----

rotation_lock = threading.Lock()


def load_zone(name: str) -> ZoneInfo | None:
    try:
        return ZoneInfo(name)
    except Exception:  # ZoneInfoNotFoundError, ValueError, OSError - смотря что за имя
        return None


def default_rotation_tz() -> str:
    env = os.environ.get("TZ", "")
    return env if env and load_zone(env) else ROTATION_DEFAULT_TZ


def rotation_defaults() -> dict:
    return {
        "enabled": False,
        "mode": "interval",
        "interval_hours": ROTATION_DEFAULT_HOURS,
        # Режим daily: местное ЧЧ:ММ раз в 24 или 48 часов. Дата первой смены
        # нужна для 48 часов: без неё чётность дней поплывёт после пропуска.
        "period_hours": 24,
        "at_time": "04:00",
        "anchor_date": None,
        "tz": default_rotation_tz(),
        "pool": list(ROTATION_DEFAULT_POOL),
        "next_at": None,
        "next_dest": None,
        "next_sni": None,
        "last_error": None,
        "history": [],
    }


def get_rotation(creds: dict) -> dict:
    rot = rotation_defaults()
    rot.update(creds.get("rotation") or {})
    return rot


def load_creds() -> dict:
    return json.loads(CREDS_FILE.read_text())


# ------------------------------------------------------------ domains ----

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")



def parse_domains(text: str) -> list[str]:
    out: list[str] = []
    for raw in re.split(r"[\s,;]+", text or ""):
        d = raw.strip().lower().strip(".")
        if d.startswith("#") or not d:
            continue
        d = d.split("://")[-1].split("/")[0].split(":")[0]
        if d.startswith("*."):
            d = d[2:]
        if _DOMAIN_RE.match(d) and d not in out:
            out.append(d)
    return out


# --------------------------------------------------------------- warp ----
#
# Cloudflare WARP как второй выход релея. Сайты видят ASN хостера релея, и
# часть из них режет его независимо от страны: на Timeweb (AS210976) Google
# отправлял Gemini на капчу /sorry, Canva отдавала 403. Через WARP те же
# запросы уходят с адреса Cloudflare (AS13335) в той же стране.
#
# Через WARP идёт только список доменов: на проверке WARP давал ~65%
# скорости прямого выхода и втрое большую задержку первого байта.
#
# Аккаунт бесплатный и анонимный: регистрация - один запрос к API клиента
# 1.1.1.1 с публичным ключом WireGuard. Туннель держит сам xray (outbound
# wireguard в userspace) - ни модуля ядра, ни wg-quick не нужно.
#
# Живость проверяет warp_loop через отдельный SOCKS-вход на loopback,
# который всегда ведёт в WARP. После WARP_FAIL_LIMIT неудач подряд правила
# по доменам снимаются и трафик идёт напрямую; вход проверки остаётся,
# и при первой удачной проверке правила возвращаются.

WARP_API = "https://api.cloudflareclient.com/v0a2158"
WARP_API_HEADERS = {
    "User-Agent": "okhttp/3.12.1",
    "CF-Client-Version": "a-6.11-2223",
    "Content-Type": "application/json",
}
WARP_DEFAULT_ENDPOINT = "162.159.192.1:2408"
WARP_ENDPOINT_PORT = 2408
WARP_MTU = 1280
WARP_PROBE_PORT = int(os.environ.get("WARP_PROBE_PORT", "10087"))
WARP_CHECK_SECONDS = 300
WARP_FAIL_LIMIT = 3
WARP_TIMEOUT = 15
# Сервисы, которые ограничивают доступ по стране или по сети хостера.
# Поддомены включаются: "openai.com" покрывает api.openai.com и auth.openai.com.
WARP_DEFAULT_DOMAINS = (
    "chatgpt.com",                        # ChatGPT
    "openai.com",                         # API, вход и платежи OpenAI
    "oaistatic.com",                      # статика ChatGPT, без неё не грузится интерфейс
    "claude.ai",                          # Claude
    "anthropic.com",                      # API и консоль Anthropic
    "gemini.google.com",                  # Gemini: напрямую Google уводил на капчу
    "aistudio.google.com",                # Google AI Studio
    "generativelanguage.googleapis.com",  # Gemini API
    "canva.com",                          # Canva: напрямую 403
    "notion.so",                          # Notion
)


def warp_defaults() -> dict:
    return {
        "enabled": False,
        "dns": True,
        "domains": list(WARP_DEFAULT_DOMAINS),
        "account": None,
        "registered_at": None,
        "healthy": True,
        "fails": 0,
        "last_check": None,
        "last_ok": None,
        "exit_ip": None,
        "last_error": None,
    }


def get_warp(creds: dict) -> dict:
    w = warp_defaults()
    w.update(creds.get("warp") or {})
    return w


def run_wg_keys() -> dict:
    """Пара ключей WireGuard от `xray wg` (тот же разбор, что у x25519)."""
    return run_x25519("wg")


def _warp_request(method: str, path: str, body: dict | None = None,
                  token: str | None = None) -> dict:
    import urllib.request
    headers = dict(WARP_API_HEADERS)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        WARP_API + path, method=method, headers=headers,
        data=json.dumps(body).encode() if body is not None else None,
    )
    with urllib.request.urlopen(req, timeout=WARP_TIMEOUT) as resp:
        raw = resp.read(256 * 1024)
    return json.loads(raw) if raw.strip() else {}


def _warp_endpoint(peer: dict) -> str:
    """Адрес Cloudflare из ответа. Порт в нём 0 - ставим стандартный."""
    ep = peer.get("endpoint") or {}
    v4 = ep.get("v4") or ""
    host = v4.rsplit(":", 1)[0] if v4 else ""
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return f"{host}:{WARP_ENDPOINT_PORT}"
    return ep.get("host") or WARP_DEFAULT_ENDPOINT


def parse_warp_registration(reg: dict, private_key: str) -> dict:
    """Ответ /reg -> всё, что нужно outbound'у. Новые версии API отдают
    объект напрямую, старые - внутри "result"."""
    reg = reg.get("result") or reg
    cfg = reg["config"]
    peer = cfg["peers"][0]
    addrs = cfg["interface"]["addresses"]
    reserved = list(base64.b64decode(cfg.get("client_id") or ""))
    if len(reserved) != 3:
        reserved = [0, 0, 0]
    return {
        "id": reg["id"],
        "token": reg.get("token"),
        "private_key": private_key,
        "peer_public_key": peer["public_key"],
        "endpoint": _warp_endpoint(peer),
        "address_v4": addrs["v4"],
        "address_v6": addrs.get("v6"),
        "reserved": reserved,
        "account_type": (reg.get("account") or {}).get("account_type"),
    }


def warp_register() -> dict:
    keys = run_wg_keys()
    body = {
        "key": keys["public_key"],
        "install_id": "",
        "fcm_token": "",
        "tos": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "type": "Android",
        "locale": "en_US",
    }
    reg = _warp_request("POST", "/reg", body)
    return parse_warp_registration(reg, keys["private_key"])


def warp_unregister(account: dict | None) -> None:
    """Удалить устройство в Cloudflare. Не вышло - не страшно: аккаунт
    анонимный, ключи у нас всё равно стираются."""
    if not account or not account.get("token"):
        return
    try:
        _warp_request("DELETE", f"/reg/{account['id']}", token=account["token"])
    except Exception:
        pass


def warp_route_domains(creds: dict) -> list[str]:
    """Домены, которые сейчас действительно идут через WARP."""
    w = get_warp(creds)
    if not (w["enabled"] and w["account"] and w["healthy"]):
        return []
    return w["domains"]


def warp_xray_parts(creds: dict) -> tuple[list[dict], list[dict], list[dict]]:
    """Входы, выходы и правила для конфига. Вход проверки и outbound есть,
    пока WARP включён; правила по доменам - только пока он жив."""
    w = get_warp(creds)
    acc = w["account"]
    if not (w["enabled"] and acc):
        return [], [], []
    addresses = [f"{acc['address_v4']}/32"]
    if acc.get("address_v6"):
        addresses.append(f"{acc['address_v6']}/128")
    inbounds = [{
        "listen": "127.0.0.1",
        "port": WARP_PROBE_PORT,
        "protocol": "socks",
        "tag": "warp-probe",
        "settings": {"udp": False},
    }]
    outbounds = [{
        "protocol": "wireguard",
        "tag": "warp",
        "settings": {
            "secretKey": acc["private_key"],
            "address": addresses,
            "peers": [{
                "publicKey": acc["peer_public_key"],
                "endpoint": acc["endpoint"],
                "allowedIPs": ["0.0.0.0/0", "::/0"],
            }],
            "reserved": acc["reserved"],
            "mtu": WARP_MTU,
            "domainStrategy": "ForceIP",
        },
    }]
    rules = [{"type": "field", "inboundTag": ["warp-probe"], "outboundTag": "warp"}]
    domains = warp_route_domains(creds)
    if domains:
        rules.append({"type": "field", "inboundTag": ["vless-in"],
                      "domain": [f"domain:{d}" for d in domains], "outboundTag": "warp"})
    return inbounds, outbounds, rules


# DoH Cloudflare по IP: адрес сервера не нужно резолвить заранее.
WARP_DOH_SERVERS = ("https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query")
WARP_DNS_TAG = "dns-warp"


def warp_dns_parts(creds: dict) -> tuple[dict | None, list[dict], list[dict]]:
    """DNS релея через DoH Cloudflare внутри WARP: резолвер видит адрес
    Cloudflare, а не релея, и хостер не видит запросов. Пока WARP не
    отвечает, тот же DoH идёт напрямую, чтобы резолв не встал. Системный
    DNS (localhost) - последний запасной вариант, если DoH недоступен совсем.

    Обычные DNS-запросы клиентов (UDP 53: так резолвят клиенты каскада)
    перехватываются в тот же DoH; запросы не про адреса (TXT, HTTPS, MX)
    встроенный DNS не обрабатывает, они идут к исходному серверу как раньше."""
    w = get_warp(creds)
    if not (w["enabled"] and w["account"] and w["dns"]):
        return None, [], []
    dns = {
        "tag": WARP_DNS_TAG,
        "servers": [*WARP_DOH_SERVERS, "localhost"],
        "queryStrategy": "UseIP",
    }
    outbounds = [{"protocol": "dns", "tag": "dns-hijack", "settings": {"nonIPQuery": "skip"}}]
    rules = [
        {"type": "field", "inboundTag": [WARP_DNS_TAG],
         "outboundTag": "warp" if w["healthy"] else "direct"},
        {"type": "field", "inboundTag": ["vless-in"], "network": "udp", "port": 53,
         "outboundTag": "dns-hijack"},
    ]
    return dns, outbounds, rules


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("соединение закрыто")
        data += chunk
    return data


def warp_probe(port: int | None = None, timeout: float = WARP_TIMEOUT) -> dict:
    """Запрос к cdn-cgi/trace Cloudflare через вход проверки. Ответ trace
    сам говорит, пришёл ли запрос из WARP (warp=on) и с какого адреса."""
    host = "www.cloudflare.com"
    with socket.create_connection(("127.0.0.1", port or WARP_PROBE_PORT), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        if _recv_exact(s, 2) != b"\x05\x00":
            raise ConnectionError("SOCKS не принял рукопожатие")
        name = host.encode()
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + (80).to_bytes(2, "big"))
        head = _recv_exact(s, 4)
        if head[1] != 0:
            raise ConnectionError(f"SOCKS отказал в соединении (код {head[1]})")
        skip = {1: 4, 4: 16}.get(head[3])
        if skip is None:
            skip = _recv_exact(s, 1)[0]
        _recv_exact(s, skip + 2)
        s.sendall(f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\n"
                  "User-Agent: curl/8\r\nConnection: close\r\n\r\n".encode())
        raw = b""
        while len(raw) < 64 * 1024:
            chunk = s.recv(4096)
            if not chunk:
                break
            raw += chunk
    body = raw.split(b"\r\n\r\n", 1)[-1].decode("utf-8", "replace")
    trace = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
    if trace.get("warp") not in ("on", "plus"):
        raise ConnectionError(f"запрос ушёл мимо WARP (warp={trace.get('warp', '?')})")
    return {"ip": trace.get("ip"), "loc": trace.get("loc"), "warp": trace.get("warp")}


def warp_apply(creds: dict, w: dict) -> dict:
    """Сохранить настройки WARP и применить конфиг. Под rotation_lock."""
    creds["warp"] = w
    save_creds(creds)
    try:
        apply_config(creds)
    except ConfigError as exc:
        w["last_error"] = f"xray не принял конфиг: {exc}"
        creds["warp"] = w
        save_creds(creds)
    return w


def warp_check() -> dict:
    """Проверить туннель и поправить маршруты, если состояние сменилось.
    Вызывать под rotation_lock."""
    creds = load_creds()
    w = get_warp(creds)
    if not (w["enabled"] and w["account"]):
        return w
    now = datetime.now(timezone.utc).isoformat()
    was_healthy = w["healthy"]
    try:
        info = warp_probe()
    except Exception as exc:
        w["fails"] += 1
        w["last_error"] = f"проверка не прошла: {exc}"
        if w["fails"] >= WARP_FAIL_LIMIT:
            w["healthy"] = False
    else:
        w.update(fails=0, healthy=True, last_ok=now, last_error=None,
                 exit_ip=f"{info['ip']} ({info['loc']})")
    w["last_check"] = now
    if w["healthy"] != was_healthy:
        return warp_apply(creds, w)
    creds["warp"] = w
    save_creds(creds)
    return w


def warp_headline(w: dict) -> str:
    if not w["account"]:
        return "не подключено"
    if not w["enabled"]:
        return "выключено"
    if not w["healthy"]:
        return "не отвечает, трафик идёт напрямую"
    ip = f", выход {html.escape(w['exit_ip'])}" if w["exit_ip"] else ""
    dns = ", DNS через WARP" if w["dns"] else ""
    return f"работает, доменов: {len(w['domains'])}{dns}{ip}"


def warp_loop(stop_event: threading.Event):
    # Первая проверка вскоре после старта: если туннель не встал, правила
    # снимутся раньше, чем клиенты успеют упереться в таймауты.
    delay = 20
    while not stop_event.wait(delay):
        delay = WARP_CHECK_SECONDS
        try:
            w = get_warp(load_creds())
            if not (w["enabled"] and w["account"]):
                continue
            with rotation_lock:
                warp_check()
        except Exception:
            continue


def parse_pool(text: str) -> list[str]:
    """Пул из текстового поля: по хосту в строке, запятые и пробелы тоже
    сойдут за разделители, порт отбрасываем — всё равно 443."""
    hosts: list[str] = []
    for raw in re.split(r"[\s,;]+", text or ""):
        host = raw.strip().lower().split(":")[0].strip("/")
        if host and re.fullmatch(r"[a-z0-9.-]+", host) and host not in hosts:
            hosts.append(host)
    return hosts


def dest_problems(version: str | None, alpn: str | None, cert_bytes: int, chain_len: int,
                  ms: int, max_ms: int | None = None) -> list[str]:
    """Чем хост не годится в dest; пустой список — годится. Вынесено из
    check_dest, чтобы критерии проверялись без сети."""
    max_ms = DEST_MAX_HANDSHAKE_MS if max_ms is None else max_ms
    problems = []
    if version != "TLSv1.3":
        problems.append(f"{version} вместо TLS 1.3")
    if alpn != "h2":
        problems.append("нет h2 в ALPN")
    if not chain_len:
        problems.append("не удалось прочитать цепочку сертификатов")
    elif cert_bytes > CERT_RECORD_LIMIT:
        problems.append(f"цепочка сертификатов {cert_bytes} байт — больше лимита REALITY")
    if ms > max_ms:
        problems.append(f"рукопожатие {ms} мс — дальше бюджета {max_ms} мс, "
                        "это платит каждое соединение клиента")
    return problems


def check_dest(dest: str, timeout: float = DEST_CHECK_TIMEOUT) -> dict:
    """Годится ли хост в camouflage dest.

    Проверка идёт с этого же сервера, тем же путём, каким к dest пойдёт
    xray. Требования — те, без которых REALITY не поднимет рукопожатие:
    TLS 1.3, h2 в ALPN и цепочка сертификатов короче лимита. Последнее —
    не теория: www.microsoft.com с раздутым Certificate однажды уложил
    каскад на несколько дней, при том что обе стороны выглядели живыми.

    Четвёртое требование — задержка: TCP+TLS до dest должны укладываться
    в DEST_MAX_HANDSHAKE_MS, потому что REALITY повторяет этот поход на
    каждое рукопожатие клиента. Имя разрешается до запуска секундомера:
    xray резолвит dest один раз и дальше держит в кэше, а нам важен
    именно путь до хоста, а не скорость DNS."""
    host, _, port_text = dest.partition(":")
    try:
        port = int(port_text or 443)
    except ValueError:
        return {"host": host, "ok": False, "error": f"непонятный порт «{port_text}»"}
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    try:
        # IPv4 вперёд: маршрутизатор SNI ходит только по нему, а нерабочий IPv6
        # релея забраковал бы годный хост.
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        family, _, _, _, sockaddr = min(infos, key=lambda info: info[0] != socket.AF_INET)
    except Exception as exc:
        return {"host": host, "ok": False, "error": f"{type(exc).__name__}: {exc}"[:140]}
    best_ms = None
    version = alpn = None
    chain = []
    for _ in range(DEST_CHECK_ATTEMPTS):
        started = time.monotonic()
        try:
            with socket.socket(family, socket.SOCK_STREAM) as raw:
                raw.settimeout(timeout)
                raw.connect(sockaddr)
                with ctx.wrap_socket(raw, server_hostname=host) as tls:
                    elapsed = int((time.monotonic() - started) * 1000)
                    version = tls.version()
                    alpn = tls.selected_alpn_protocol()
                    # Публичного метода до 3.13 нет; private-имя стабильно
                    # с 3.10, и другого способа увидеть всю цепочку у ssl нет.
                    getter = getattr(tls, "get_unverified_chain", None) or tls._sslobj.get_unverified_chain
                    chain = getter() or []
        except Exception as exc:
            return {"host": host, "ok": False, "error": f"{type(exc).__name__}: {exc}"[:140]}
        best_ms = elapsed if best_ms is None else min(best_ms, elapsed)
    # Размер Certificate-сообщения TLS: 4 байта заголовка, затем на каждый
    # сертификат 3 байта длины, сам DER и 2 байта пустых расширений.
    cert_bytes = 4 + sum(len(c.public_bytes(ssl._ssl.ENCODING_DER)) + 5 for c in chain)
    problems = dest_problems(version, alpn, cert_bytes, len(chain), best_ms)
    # «Годен, но далеко» — отдельный признак: такой хост всё ещё лучше,
    # чем не менять маскировку вовсе, если ближе никого нет.
    protocol_ok = not dest_problems(version, alpn, cert_bytes, len(chain), best_ms, max_ms=10**9)
    return {
        "host": host,
        "ok": not problems,
        "slow": protocol_ok and bool(problems),
        "tls": version,
        "alpn": alpn,
        "cert_bytes": cert_bytes,
        "ms": best_ms,
        "error": "; ".join(problems) or None,
    }


def pick_candidate(pool: list[str], exclude: str | None) -> tuple[str | None, list[str]]:
    """Хост пула для следующей смены; текущий не берём, чтобы смена была
    сменой. Возвращает (хост, список отказов).

    Проверяются все кандидаты. Из уложившихся в бюджет задержки берётся
    случайный — так у маскировки нет любимчика. Если в бюджет не уложился
    никто, а по TLS-критериям годные есть — берётся самый быстрый из них:
    отказаться от смены значило бы остаться на текущем хосте, который в
    ту же минуту ничуть не ближе (в 07:55 15.09 так и вышло: сеть моргнула,
    все восемь хостов показали 60-200 мс, ротация отказалась целиком).
    Ничего годного нет — None."""
    candidates = [h for h in pool if h and h != exclude] or list(pool)
    random.shuffle(candidates)
    failures = []
    within: list[str] = []
    slow: list[tuple[int, str]] = []
    for host in candidates:
        result = check_dest(f"{host}:443")
        if result["ok"]:
            within.append(host)
        elif result.get("slow"):
            slow.append((result["ms"], host))
            failures.append(f"{host}: {result['error']}")
        else:
            failures.append(f"{host}: {result['error']}")
    if within:
        return within[0], failures
    if slow:
        slow.sort()
        return slow[0][1], failures
    return None, failures


def _record(rot: dict, entry: dict) -> None:
    rot["history"].insert(0, entry)
    del rot["history"][ROTATION_HISTORY_MAX:]


def local_moment(day: date, at_time: str, tz: ZoneInfo) -> datetime:
    """Момент ЧЧ:ММ местного дня в UTC. Несуществующее время (переход на
    летнее) сдвигается на первую существующую минуту после него, из двух
    одинаковых (переход на зимнее) берётся первое."""
    hour, minute = map(int, at_time.split(":"))
    wall = datetime(day.year, day.month, day.day, hour, minute)
    for _ in range(24 * 60):
        moment = wall.replace(tzinfo=tz, fold=0).astimezone(timezone.utc)
        if moment.astimezone(tz).replace(tzinfo=None) == wall:
            break
        wall += timedelta(minutes=1)
    return moment


def daily_next_at(rot: dict, now: datetime) -> datetime:
    """Ближайшее at_time строго позже now. Считается в местном времени, а не
    прибавлением часов к UTC: смена остаётся в то же ЧЧ:ММ при переводе часов."""
    tz = load_zone(rot["tz"]) or ZoneInfo("UTC")
    today = now.astimezone(tz).date()
    anchor = date.fromisoformat(rot["anchor_date"]) if rot["anchor_date"] else None
    for offset in range(-1, 4):
        day = today + timedelta(days=offset)
        if rot["period_hours"] == 48 and anchor and (day - anchor).days % 2:
            continue
        moment = local_moment(day, rot["at_time"], tz)
        if moment > now:
            return moment
    return now + timedelta(hours=rot["period_hours"])


def compute_next_at(rot: dict, now: datetime) -> datetime:
    if rot["mode"] == "daily":
        return daily_next_at(rot, now)
    return now + timedelta(hours=rot["interval_hours"])


def plan_next(creds: dict, now: datetime | None = None, retry: bool = False) -> dict:
    """Выбирает и объявляет следующую пару dest/SNI и момент смены.

    Объявляем заранее, а не в момент смены, ради каскада: панель на первом
    сервере узнаёт время из /api/sync и приходит за новыми параметрами
    через несколько секунд после него — вместо того чтобы обнаружить
    поломку на очередном пятиминутном опросе."""
    rot = get_rotation(creds)
    now = now or datetime.now(timezone.utc)
    due = compute_next_at(rot, now)
    host, failures = pick_candidate(rot["pool"], exclude=creds.get("sni"))
    if host:
        rot["next_at"] = due.isoformat()
        rot["next_dest"], rot["next_sni"], rot["last_error"] = f"{host}:443", host, None
    elif rot["mode"] == "daily" and not retry:
        # Смена уже прошла, повторять нечего: хост выберется в момент
        # следующей, в её обычное время. retry - смена только что не удалась.
        rot["next_at"] = due.isoformat()
        rot["next_dest"] = rot["next_sni"] = None
        rot["last_error"] = ("ни один хост пула не прошёл проверку, хост выберем "
                             "в момент смены - " + "; ".join(failures))
    else:
        # Не через полный интервал, а скоро — см. ROTATION_RETRY_SECONDS.
        rot["next_at"] = min(now + timedelta(seconds=ROTATION_RETRY_SECONDS), due).isoformat()
        rot["next_dest"] = rot["next_sni"] = None
        rot["last_error"] = ("ни один хост пула не прошёл проверку, повторю через "
                             f"{ROTATION_RETRY_SECONDS // 60} мин — " + "; ".join(failures))
    creds["rotation"] = rot
    save_creds(creds)
    return rot


def apply_camouflage(creds: dict, dest: str, sni: str, now: datetime | None = None) -> None:
    now = now or datetime.now(timezone.utc)
    previous = creds.get("sni")
    # Истёкшие окна вычищаются здесь же, при следующей смене: отдельный
    # перезапуск xray ради уборки списка рвал бы соединения клиентов.
    grace = [g for g in _grace_entries(creds, now) if g["sni"] != sni]
    if previous and previous != sni:
        grace = [g for g in grace if g["sni"] != previous]
        grace.append({"sni": previous, "until": (now + timedelta(seconds=SNI_GRACE_SECONDS)).isoformat()})
    # Сначала проверка: нельзя объявить панели SNI, которого xray не примет.
    candidate = dict(creds, sni_grace=grace, dest=dest, sni=sni)
    sync_router(candidate, now)
    text = prepare_config(candidate, now)
    creds.update(sni_grace=grace, dest=dest, sni=sni)
    save_creds(creds)
    if text is not None:
        install_config(text)


def rotate_now(creds: dict, reason: str = "по расписанию", now: datetime | None = None) -> dict:
    """Переключиться на объявленный хост (или, если он за это время
    испортился, на любой годный из пула) и объявить следующий."""
    rot = get_rotation(creds)
    now = now or datetime.now(timezone.utc)
    planned = rot.get("next_sni")
    note = None
    host = planned if planned and check_dest(f"{planned}:443")["ok"] else None
    if not host:
        host, failures = pick_candidate(rot["pool"], exclude=creds.get("sni"))
        note = (f"{planned} не прошёл перепроверку, взят другой" if planned
                else "объявленного хоста не было, выбран на месте")
        if not host:
            rot["last_error"] = "смена не удалась: " + "; ".join(failures)
            _record(rot, {"at": now.isoformat(), "ok": False, "reason": reason, "note": rot["last_error"]})
            creds["rotation"] = rot
            return plan_next(creds, now, retry=True)
    previous = creds.get("sni")
    try:
        apply_camouflage(creds, f"{host}:443", host, now=now)
    except ConfigError as exc:
        rot["last_error"] = f"xray не принял конфиг: {exc}"
        _record(rot, {"at": now.isoformat(), "ok": False, "reason": reason, "note": rot["last_error"]})
        creds["rotation"] = rot
        return plan_next(creds, now, retry=True)
    _record(rot, {"at": now.isoformat(), "ok": True, "reason": reason,
                  "from": previous, "sni": host, "note": note})
    creds["rotation"] = rot
    return plan_next(creds, now)


def rotation_tick(now: datetime | None = None) -> str:
    """Один такт планировщика. Возвращает, что сделал, — для журнала и
    тестов: off / planned / waiting / rotated / missed."""
    now = now or datetime.now(timezone.utc)
    with rotation_lock:
        creds = load_creds()
        rot = get_rotation(creds)
        if not rot["enabled"]:
            return "off"
        if not rot["next_at"]:
            plan_next(creds, now)
            return "planned"
        overdue = (now - datetime.fromisoformat(rot["next_at"])).total_seconds()
        if overdue < 0:
            return "waiting"
        if overdue > ROTATION_MISSED_SECONDS:
            plan_next(creds, now)
            return "missed"
        rotate_now(creds, now=now)
        return "rotated"


def rotation_loop(stop_event: threading.Event):
    while not stop_event.wait(ROTATION_CHECK_SECONDS):
        try:
            rotation_tick()
        except Exception:
            # Фоновая ротация не имеет права уронить релей: пропустили
            # такт — попробуем на следующем.
            continue


# --------------------------------------------------------------- xray -----

xray_proc: subprocess.Popen | None = None
xray_lock = threading.Lock()
_running_config_hash: str | None = None


def _start_xray_locked():
    global xray_proc, _running_config_hash
    try:
        _running_config_hash = _config_hash(CONFIG_FILE.read_text())
    except OSError:
        _running_config_hash = None
    xray_proc = subprocess.Popen([XRAY_BIN, "run", "-config", str(CONFIG_FILE)])
    with state_lock:
        state["xray_running"] = True


def _stop_xray_locked():
    if xray_proc and xray_proc.poll() is None:
        xray_proc.terminate()
        try:
            xray_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            xray_proc.kill()
    with state_lock:
        state["xray_running"] = False


def start_xray():
    with xray_lock:
        _start_xray_locked()


def stop_xray():
    with xray_lock:
        _stop_xray_locked()


_restart_defer = threading.local()
_restart_timer: threading.Timer | None = None
_restart_timer_lock = threading.Lock()


@contextmanager
def xray_restart_after_response():
    """Внутри блока restart_xray() не перезапускает xray сразу, а
    планирует перезапуск через XRAY_RESTART_DEFER_SECONDS - чтобы ответ
    успел уйти клиенту, который ходит через этот же xray."""
    _restart_defer.on = True
    try:
        yield
    finally:
        _restart_defer.on = False


def _schedule_xray_restart():
    global _restart_timer
    with _restart_timer_lock:
        if _restart_timer is not None:
            _restart_timer.cancel()
        _restart_timer = threading.Timer(XRAY_RESTART_DEFER_SECONDS, restart_xray)
        _restart_timer.daemon = True
        _restart_timer.start()


def restart_xray():
    """Apply a config change without restarting the whole container.

    Остановка, пауза и запуск — под одним замком. Раньше замок брался на
    каждый шаг отдельно, и в паузу между ними влезал watchdog: видел
    завершённый процесс и поднимал свой, после чего restart поднимал
    второй. Оба слушали 8443 (SO_REUSEPORT), первый терялся навсегда —
    его никто не останавливал, статистика делилась надвое, а смена dest
    к нему не доезжала."""
    if getattr(_restart_defer, "on", False):
        _schedule_xray_restart()
        return
    with xray_lock:
        _stop_xray_locked()
        time.sleep(0.5)
        _start_xray_locked()


def watchdog_tick(stop_event: threading.Event) -> bool:
    """Один такт сторожа: поднять xray, если он упал. Возвращает, был ли
    запуск. Под тем же замком, что и restart_xray, — иначе сторож
    считает штатную перезагрузку падением."""
    with xray_lock:
        if xray_proc is None or xray_proc.poll() is None:
            return False
        with state_lock:
            state["xray_running"] = False
        if stop_event.is_set():
            return False
        _start_xray_locked()
        return True


IP_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]+\]):\d+ accepted")


def is_own_probe(ip: str) -> bool:
    """Самопроверка ходит через вход с loopback: это не клиент."""
    return ip == "127.0.0.1"


def tail_access_log(stop_event: threading.Event):
    ACCESS_LOG.touch(exist_ok=True)
    # Двоичный режим: нужен tell() как настоящая позиция в байтах.
    with ACCESS_LOG.open("rb") as f:
        f.seek(0, io.SEEK_END)
        while not stop_event.is_set():
            raw = f.readline()
            if not raw:
                # rotate_access_log обрезает файл на месте. Позиция остаётся
                # за его концом, и без этой проверки новые строки не читаются.
                try:
                    if ACCESS_LOG.stat().st_size < f.tell():
                        f.seek(0)
                        continue
                except OSError:
                    pass
                time.sleep(1)
                continue
            line = raw.decode("utf-8", "replace")
            m = IP_RE.search(line)
            if m and "vless-in" in line and not is_own_probe(m.group(1)):
                with state_lock:
                    state["connected"] = True
                    state["last_connect"] = datetime.now(timezone.utc).isoformat()
                    state["last_client_ip"] = m.group(1)
                    state["connect_count"] += 1


def poll_stats(stop_event: threading.Event):
    prev_total = None
    while not stop_event.is_set():
        time.sleep(5)
        try:
            out = subprocess.run(
                [XRAY_BIN, "api", "statsquery", f"-server={STATS_API_ADDR}",
                 "-pattern", "inbound>>>vless-in>>>traffic"],
                capture_output=True, text=True, timeout=5,
            )
            if out.returncode != 0:
                continue
            data = json.loads(out.stdout)
            up = down = 0
            for item in data.get("stat", []):
                name = item.get("name", "")
                val = int(item.get("value", 0))
                if name.endswith("uplink"):
                    up = val
                elif name.endswith("downlink"):
                    down = val
            total = up + down
            active = prev_total is not None and total > prev_total
            prev_total = total
            now = datetime.now(timezone.utc)
            with state_lock:
                state["traffic_uplink"] = up
                state["traffic_downlink"] = down
                state["traffic_active"] = active
                state["traffic_checked_at"] = now.isoformat()
                traffic_history.append({"t": now.isoformat(), "up": up, "down": down})
                if len(traffic_history) > HISTORY_MAX:
                    del traffic_history[: len(traffic_history) - HISTORY_MAX]
        except Exception:
            continue


def rotate_access_log(stop_event: threading.Event):
    """Грубая ротация: при превышении лимита обрезаем файл на месте.

    Полноценная ротация потребовала бы перезапуска xray (он держит файл
    открытым), а это разрыв всех клиентских соединений ради уборки логов.
    Лог нужен, чтобы разобрать последний инцидент, а не как вечный журнал,
    поэтому "последние N мегабайт" — разумный размен."""
    while not stop_event.is_set():
        stop_event.wait(ACCESS_LOG_CHECK_SECONDS)
        try:
            if ACCESS_LOG.exists() and ACCESS_LOG.stat().st_size > ACCESS_LOG_MAX_BYTES:
                with ACCESS_LOG.open("w"):
                    pass
        except OSError:
            continue


# ---------------------------------------------------------- sni router ----
#
# REALITY ведёт чужих не на один хост, а в локальный nginx: тот по SNI
# выбирает настоящий сайт, но только из пула. Поэтому xray может принимать весь
# пул сразу и смена SNI его не касается.
#
# Новая точка отказа: без nginx не проходит ни одно рукопожатие REALITY. Поэтому
# его держит сторож, а если поднять не вышло, конфиг возвращается к прямому dest.

router_proc: subprocess.Popen | None = None
router_lock = threading.Lock()
router_up = False
_router_text: str | None = None


def _resolvers() -> list[str]:
    """nginx не умеет системный резолвер, ему нужен адрес."""
    found = []
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                found.append(f"[{parts[1]}]" if ":" in parts[1] else parts[1])
    except OSError:
        pass
    return found or ["1.1.1.1", "8.8.8.8"]


def router_conf(routes: dict[str, str], default: str) -> str:
    """Неизвестное имя идёт на текущий хост: так же, как было бы без
    маршрутизатора. Посторонний адрес через него не достать."""
    lines = "\n".join(f"        {name} {target};" for name, target in sorted(routes.items()))
    return f"""load_module {NGINX_STREAM_MODULE};
worker_processes 1;
pid /tmp/sni-router.pid;
error_log stderr warn;
events {{ worker_connections 4096; }}
stream {{
    resolver {' '.join(_resolvers())} ipv6=off valid=300s;
    map $ssl_preread_server_name $sni_target {{
{lines}
        default {default};
    }}
    server {{
        listen 127.0.0.1:{SNI_ROUTER_PORT};
        ssl_preread on;
        proxy_connect_timeout 5s;
        proxy_pass $sni_target;
    }}
}}
"""


def _stop_router_locked() -> None:
    global router_proc, router_up, _router_text
    if router_proc is not None and router_proc.poll() is None:
        router_proc.terminate()
        try:
            router_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            router_proc.kill()
    router_proc = None
    router_up = False
    _router_text = None


def stop_router() -> None:
    with router_lock:
        _stop_router_locked()


def sync_router(creds: dict, now: datetime | None = None) -> bool:
    """Привести nginx к настройкам. True, если маршрутизатор работает."""
    global router_proc, router_up, _router_text
    routes = router_routes(creds, now)
    with router_lock:
        if not routes or not Path(NGINX_BIN).exists():
            _stop_router_locked()
            return False
        text = router_conf(routes, creds["dest"])
        alive = router_proc is not None and router_proc.poll() is None
        if alive and text == _router_text:
            return True
        candidate = SNI_ROUTER_CONF.with_suffix(".new")
        candidate.write_text(text)
        try:
            out = subprocess.run([NGINX_BIN, "-e", "stderr", "-t", "-c", str(candidate)],
                                 capture_output=True, text=True, timeout=15)
            error = out.stderr.strip()[-300:] if out.returncode != 0 else None
        except (OSError, subprocess.SubprocessError) as exc:
            error = str(exc)
        with state_lock:
            state["router_error"] = error
        if error:
            router_up = alive
            return alive
        candidate.replace(SNI_ROUTER_CONF)
        if alive:
            # Перезагрузка мягкая: прежний воркер доводит свои соединения.
            router_proc.send_signal(signal.SIGHUP)
        else:
            router_proc = subprocess.Popen(
                [NGINX_BIN, "-e", "stderr", "-c", str(SNI_ROUTER_CONF), "-g", "daemon off;"])
            try:
                router_proc.wait(timeout=0.3)
            except subprocess.TimeoutExpired:
                pass
        _router_text = text
        router_up = router_proc.poll() is None
        return router_up


def router_tick() -> None:
    """Такт сторожа: поднять упавший nginx, а не вышло - вернуть прямой dest."""
    if router_proc is None or router_proc.poll() is None:
        return
    with rotation_lock:
        try:
            apply_config(load_creds())
        except ConfigError:
            pass  # ошибка уже в статусе


def watchdog(stop_event: threading.Event):
    while not stop_event.is_set():
        time.sleep(5)
        watchdog_tick(stop_event)
        router_tick()


_stop_event = threading.Event()


@asynccontextmanager
async def lifespan(app: FastAPI):
    creds = provision()
    sync_router(creds)
    render_config(creds)
    start_xray()
    threads = [
        threading.Thread(target=tail_access_log, args=(_stop_event,), daemon=True),
        threading.Thread(target=watchdog, args=(_stop_event,), daemon=True),
        threading.Thread(target=poll_stats, args=(_stop_event,), daemon=True),
        threading.Thread(target=rotate_access_log, args=(_stop_event,), daemon=True),
        threading.Thread(target=rotation_loop, args=(_stop_event,), daemon=True),
        threading.Thread(target=warp_loop, args=(_stop_event,), daemon=True),
        threading.Thread(target=self_update.run, args=(_stop_event,), daemon=True),
        threading.Thread(target=selfcheck.run, args=(_stop_event, load_creds, XRAY_BIN), daemon=True),
        threading.Thread(target=notify.run, args=(_stop_event,), daemon=True),
    ]
    for t in threads:
        t.start()
    try:
        yield
    finally:
        _stop_event.set()
        stop_xray()
        stop_router()


app = FastAPI(lifespan=lifespan, dependencies=[Depends(check_auth)])


def current_host() -> str:
    if PUBLIC_HOST:
        return PUBLIC_HOST
    try:
        return subprocess.run(
            # -4: на сервере с IPv6 ifconfig.me иначе отвечает IPv6-адресом,
            # а каскад и клиенты ходят к релею по IPv4.
            ["sh", "-c", "curl -4 -s --max-time 3 https://ifconfig.me || true"],
            capture_output=True, text=True,
        ).stdout.strip() or "YOUR-SERVER-IP"
    except Exception:
        return "YOUR-SERVER-IP"


def current_host_v6() -> str | None:
    """Глобальный IPv6 этого сервера или None. Временные (privacy) и
    устаревшие адреса не годятся: панель запомнит адрес надолго."""
    import ipaddress

    if PUBLIC_HOST_V6.strip().lower() == "off":
        return None
    if PUBLIC_HOST_V6.strip():
        return PUBLIC_HOST_V6.strip().strip("[]")
    try:
        lines = Path("/proc/net/if_inet6").read_text().splitlines()
    except OSError:
        return None
    for line in lines:
        parts = line.split()
        if len(parts) < 6 or parts[3] != "00":
            continue
        # 0x01 temporary, 0x08 dadfailed, 0x20 deprecated, 0x40 tentative
        if int(parts[4], 16) & (0x01 | 0x08 | 0x20 | 0x40):
            continue
        addr = ipaddress.IPv6Address(int(parts[0], 16))
        if addr.is_global:
            return str(addr)
    return None


def human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def human_rate(bytes_per_sec: float) -> str:
    return f"{human_bytes(int(bytes_per_sec))}/s"


# ------------------------------------------------------------- routes -----

@app.get("/api/status")
def api_status():
    with state_lock:
        s = dict(state)
    creds = json.loads(CREDS_FILE.read_text()) if CREDS_FILE.exists() else {}
    host = current_host()
    s["vless_url"] = build_vless_url(creds, host) if creds else None
    s["sni"] = creds.get("sni")
    s["dest"] = creds.get("dest")
    s["port"] = creds.get("vless_port")
    s["rotation"] = get_rotation(creds) if creds else None
    s["accepted_snis"] = active_server_names(creds) if creds else []
    s["selfcheck"] = selfcheck.snapshot()
    return JSONResponse(s)


@app.get(HEALTH_PATH)
def api_health():
    """Живо ли: процесс xray запущен и клиент проходит через REALITY. 503,
    если нет, — так Docker и агент обновлений видят состояние без пароля.
    Ручка открытая, поэтому текста ошибки здесь нет: он в /api/status."""
    with state_lock:
        running = bool(state["xray_running"])
    check = selfcheck.snapshot()
    ok = running and selfcheck.healthy(check)
    return JSONResponse({"ok": ok, "xray_running": running, "selfcheck": check["state"],
                         "version": build_info()},
                        status_code=200 if ok else 503)


@app.get("/api/metrics", response_class=Response)
def api_metrics():
    """Метрики в формате Prometheus — те же, что отдаёт панель, чтобы за
    обоими сервисами следить одинаково."""
    with state_lock:
        s = dict(state)
    lines = [
        "# HELP noisefloor_relay_xray_up Жив ли процесс xray",
        "# TYPE noisefloor_relay_xray_up gauge",
        f"noisefloor_relay_xray_up {int(bool(s['xray_running']))}",
        "# HELP noisefloor_relay_selfcheck_ok Проходит ли клиент через REALITY (последняя самопроверка)",
        "# TYPE noisefloor_relay_selfcheck_ok gauge",
        f"noisefloor_relay_selfcheck_ok {int(selfcheck.healthy())}",
        "# HELP noisefloor_relay_client_connected Было ли хоть одно подключение клиента",
        "# TYPE noisefloor_relay_client_connected gauge",
        f"noisefloor_relay_client_connected {int(bool(s['connected']))}",
        "# HELP noisefloor_relay_connections_total Всего рукопожатий клиентов",
        "# TYPE noisefloor_relay_connections_total counter",
        f"noisefloor_relay_connections_total {s['connect_count']}",
        "# HELP noisefloor_relay_uplink_bytes_total Отправлено через релей",
        "# TYPE noisefloor_relay_uplink_bytes_total counter",
        f"noisefloor_relay_uplink_bytes_total {s['traffic_uplink']}",
        "# HELP noisefloor_relay_downlink_bytes_total Получено через релей",
        "# TYPE noisefloor_relay_downlink_bytes_total counter",
        f"noisefloor_relay_downlink_bytes_total {s['traffic_downlink']}",
        "# HELP noisefloor_relay_traffic_active Шёл ли трафик на последнем замере",
        "# TYPE noisefloor_relay_traffic_active gauge",
        f"noisefloor_relay_traffic_active {int(bool(s['traffic_active']))}",
    ]
    return Response(content="\n".join(lines) + "\n", media_type="text/plain; charset=utf-8")


@app.get("/api/traffic-history")
def api_traffic_history():
    with state_lock:
        hist = list(traffic_history)
    return JSONResponse(hist)


@app.get(SYNC_PATH)
def api_sync():
    """Текущие параметры подключения к этому релею — для панели на соседнем
    сервере.

    Смысл в том, чтобы SNI и camouflage dest не приходилось держать
    одинаковыми вручную: меняем их здесь, панель забирает изменение сама.
    Раньше после смены dest каскад молча переставал пропускать трафик,
    пока кто-нибудь не обновит ссылку на первом сервере руками."""
    notify.watch.seen()
    creds = json.loads(CREDS_FILE.read_text())
    rot = get_rotation(creds)
    host = current_host()
    return JSONResponse({
        "label": LABEL,
        "codename": APP_CODENAME,
        "host": host,
        "host_v6": current_host_v6(),
        "port": creds["vless_port"],
        "uuid": creds["uuid"],
        "public_key": creds["public_key"],
        "short_id": creds["short_id"],
        "sni": creds["sni"],
        "dest": creds["dest"],
        # Прежние SNI, которые релей пока ещё принимает, — чтобы панель
        # (и человек в ней) понимали, почему каскад не упал после смены.
        "accepted_snis": active_server_names(creds),
        "flow": "xtls-rprx-vision",
        "fp": "chrome",
        # Когда SNI сменится в следующий раз: панель приходит за новыми
        # параметрами сразу после этого момента, а не ждёт своего опроса.
        "rotation": {
            "enabled": rot["enabled"],
            "next_at": rot["next_at"] if rot["enabled"] else None,
            "next_sni": rot["next_sni"] if rot["enabled"] else None,
        },
        # Готовая ссылка: собирает её тот, кто знает свои настройки, —
        # меньше шансов, что стороны разойдутся в мелочах.
        "vless_url": build_vless_url(creds, host),
        # Версия релея — панель сравнивает со своей и показывает, если
        # узлы разъехались: обновлять их нужно оба, а забыть второй легко.
        "version": build_info(),
    })


@app.post("/api/sync/rotate")
def api_sync_rotate():
    """Сменить токен. Прежний перестаёт работать сразу, поэтому на панели
    соседнего сервера токен придётся обновить."""
    creds = json.loads(CREDS_FILE.read_text())
    creds["sync_token"] = secrets.token_urlsafe(32)
    save_creds(creds)
    return JSONResponse({"sync_token": creds["sync_token"]})


@app.get("/api/qr.png")
def api_qr():
    creds = json.loads(CREDS_FILE.read_text())
    url = build_vless_url(creds, current_host())
    img = qrcode.make(url)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return Response(content=buf.getvalue(), media_type="image/png")


@app.post("/api/settings")
def api_settings(dest: str = Form(...), sni: str = Form(...)):
    dest = dest.strip()
    sni = sni.strip() or dest.split(":")[0]
    if ":" not in dest:
        dest = f"{dest}:443"
    with rotation_lock, xray_restart_after_response():
        try:
            apply_camouflage(load_creds(), dest, sni)
        except ConfigError as exc:
            raise HTTPException(status_code=400, detail=f"xray не принял конфиг: {exc}") from exc
    return RedirectResponse(url="/", status_code=303)


@app.get("/api/rotation")
def api_rotation():
    creds = load_creds()
    rot = get_rotation(creds)
    rot["current_sni"] = creds.get("sni")
    rot["next_at_local"] = rotation_local(rot)
    return JSONResponse(rot)


def apply_schedule_form(rot: dict, mode: str, period_hours: str, at_time: str, tz: str) -> None:
    """Пустое поле - значение остаётся: старая форма этих полей не присылает."""
    mode = mode or rot["mode"]
    period = period_hours.strip() or str(rot["period_hours"])
    at_time = at_time.strip() or rot["at_time"]
    tz = tz.strip() or rot["tz"]
    if mode not in ROTATION_MODES:
        raise HTTPException(status_code=400, detail=f"неизвестный режим ротации: {mode}")
    if period not in ROTATION_DAILY_PERIODS:
        raise HTTPException(status_code=400, detail="период может быть только 24 или 48 часов")
    if not _HHMM_RE.fullmatch(at_time):
        raise HTTPException(status_code=400, detail="время смены нужно указать как ЧЧ:ММ")
    if not load_zone(tz):
        raise HTTPException(status_code=400, detail=f"неизвестный часовой пояс: {tz}")
    rot.update(mode=mode, period_hours=int(period), at_time=at_time, tz=tz)


@app.post("/api/rotation")
def api_rotation_save(enabled: str = Form(""), interval_hours: int = Form(ROTATION_DEFAULT_HOURS),
                      pool: str = Form(""), mode: str = Form(""), period_hours: str = Form(""),
                      at_time: str = Form(""), tz: str = Form("")):
    hosts = parse_pool(pool)
    interval_hours = max(1, min(168, interval_hours))
    with rotation_lock, xray_restart_after_response():
        creds = load_creds()
        rot = get_rotation(creds)
        was_enabled = rot["enabled"]
        schedule_was = tuple(rot[k] for k in ROTATION_SCHEDULE_FIELDS)
        rot["enabled"] = bool(enabled) and len(hosts) >= 2
        rot["interval_hours"] = interval_hours
        rot["pool"] = hosts
        apply_schedule_form(rot, mode, period_hours, at_time, tz)
        schedule_changed = schedule_was != tuple(rot[k] for k in ROTATION_SCHEDULE_FIELDS)
        if rot["mode"] == "daily" and (schedule_changed or not was_enabled or not rot["anchor_date"]):
            rot["anchor_date"] = None
            first = daily_next_at(rot, datetime.now(timezone.utc))
            rot["anchor_date"] = first.astimezone(load_zone(rot["tz"])).date().isoformat()
        if bool(enabled) and len(hosts) < 2:
            rot["last_error"] = "для ротации нужно хотя бы два хоста в пуле"
        creds["rotation"] = rot
        # Новый план нужен, если ротацию только что включили, сменили
        # интервал или объявленный хост выпал из пула. Иначе объявленное
        # время остаётся в силе — панель первого сервера уже его знает.
        replan = rot["enabled"] and (
            not was_enabled or not rot["next_at"] or schedule_changed
            or rot["next_sni"] not in hosts
        )
        if replan:
            plan_next(creds)
        else:
            if not rot["enabled"]:
                rot["next_at"] = rot["next_dest"] = rot["next_sni"] = None
            save_creds(creds)
        # Пул входит в конфиг xray и маршрутизатора.
        try:
            apply_config(load_creds())
        except ConfigError:
            pass  # работающий xray не тронут, ошибка в статусе
    return RedirectResponse(url="/", status_code=303)


@app.post("/api/rotation/now")
def api_rotation_now():
    with rotation_lock, xray_restart_after_response():
        creds = load_creds()
        if len(get_rotation(creds)["pool"]) < 2:
            raise HTTPException(status_code=400, detail="в пуле меньше двух хостов")
        rot = rotate_now(creds, reason="вручную")
    return JSONResponse({"sni": load_creds().get("sni"), "next_at": rot["next_at"],
                         "next_sni": rot["next_sni"], "error": rot["last_error"]})


@app.get("/api/warp")
def api_warp():
    w = get_warp(load_creds())
    acc = w.pop("account") or {}
    # Ключи и токен устройства наружу не отдаём.
    w["connected"] = bool(acc)
    w["endpoint"] = acc.get("endpoint")
    w["account_type"] = acc.get("account_type")
    w["active_domains"] = len(warp_route_domains(load_creds()))
    return JSONResponse(w)


@app.post("/api/warp/connect")
def api_warp_connect():
    """Зарегистрировать устройство WARP и сразу включить выход по списку."""
    try:
        account = warp_register()
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"регистрация WARP не удалась: {exc}")
    with rotation_lock, xray_restart_after_response():
        creds = load_creds()
        w = get_warp(creds)
        warp_unregister(w["account"])
        w.update(enabled=True, account=account, healthy=True, fails=0, exit_ip=None,
                 last_error=None, registered_at=datetime.now(timezone.utc).isoformat())
        warp_apply(creds, w)
    return JSONResponse({"ok": True, "error": w["last_error"]})


@app.post("/api/warp")
def api_warp_save(enabled: str = Form(""), domains: str = Form(""), dns: str = Form("")):
    with rotation_lock, xray_restart_after_response():
        creds = load_creds()
        w = get_warp(creds)
        w["enabled"] = bool(enabled) and bool(w["account"])
        w["domains"] = parse_domains(domains)
        w["dns"] = bool(dns)
        warp_apply(creds, w)
    return RedirectResponse(url="/", status_code=303)


@app.post("/api/warp/check")
def api_warp_check():
    with rotation_lock, xray_restart_after_response():
        w = warp_check()
    return JSONResponse({"healthy": w["healthy"], "exit_ip": w["exit_ip"], "error": w["last_error"]})


@app.post("/api/warp/disconnect")
def api_warp_disconnect():
    with rotation_lock, xray_restart_after_response():
        creds = load_creds()
        w = get_warp(creds)
        account = w["account"]
        domains = w["domains"]
        w = warp_defaults()
        w["domains"] = domains
        warp_apply(creds, w)
    warp_unregister(account)
    return JSONResponse({"ok": True})


@app.post("/api/rotation/check")
def api_rotation_check():
    """Прогнать проверку по всему пулу — чтобы видеть заранее, кто из
    хостов отвалится, а не узнавать об этом из журнала смен."""
    pool = get_rotation(load_creds())["pool"]
    return JSONResponse([check_dest(f"{host}:443") for host in pool])


@app.get("/api/update")
def api_update_status():
    """Какая версия стоит, что опубликовано, есть ли агент, чем кончилось
    прошлое обновление. Сеть не трогает — последний результат фоновой
    проверки."""
    return JSONResponse(self_update.status().as_dict())


@app.post("/api/update/check")
def api_update_check():
    return JSONResponse(self_update.check().as_dict())


@app.post("/api/update/apply")
def api_update_apply():
    ok, message = self_update.request_update()
    if not ok:
        raise HTTPException(status_code=409, detail=message)
    return JSONResponse({"ok": True, "message": message})


@app.post("/api/restart")
def api_restart():
    """Restart the whole container: exit the process and let
    `restart: unless-stopped` in docker-compose bring it back."""
    def _do_restart():
        time.sleep(0.5)
        stop_xray()
        stop_router()
        os._exit(0)

    threading.Thread(target=_do_restart, daemon=True).start()
    return JSONResponse({"restarting": True})


PAGE_TEMPLATE = r"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>@@APP_NAME@@ &middot; @@APP_CODENAME@@</title>
<link rel="icon" href="data:," />
<link rel="preconnect" href="https://fonts.googleapis.com" />
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600;700&family=IBM+Plex+Sans:wght@400;500;600&display=swap" rel="stylesheet" />
<style>
:root {
  --bg: #0a0c10;
  --surface: #12151b;
  --surface-2: #171b22;
  --surface-3: #1e232c;
  --line: #242a34;
  --line-soft: #1a1e26;

  --text: #e7e9ed;
  --text-dim: #838b99;
  --text-faint: #4b515c;

  --signal: #ff9f45;
  --signal-strong: #ffb768;
  --signal-dim: rgba(255, 159, 69, 0.13);
  --signal-line: rgba(255, 159, 69, 0.35);

  --good: #4fd1a5;
  --good-dim: rgba(79, 209, 165, 0.13);
  --danger: #e5484d;
  --danger-dim: rgba(229, 72, 77, 0.13);
  --danger-strong: #ff6b70;

  --font-display: "IBM Plex Mono", ui-monospace, "SFMono-Regular", Menlo, monospace;
  --font-body: "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --font-mono: "IBM Plex Mono", ui-monospace, "SFMono-Regular", Menlo, monospace;

  --radius-sm: 6px;
  --radius-md: 10px;
  --radius-lg: 16px;
  --ease: cubic-bezier(0.2, 0.8, 0.2, 1);
}
* { box-sizing: border-box; }
html, body { height: 100%; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--font-body);
  font-size: 15px;
  line-height: 1.5;
  background-image:
    radial-gradient(circle at 15% -10%, rgba(255, 159, 69, 0.06), transparent 45%),
    radial-gradient(circle at 85% 0%, rgba(79, 209, 165, 0.035), transparent 40%);
  background-attachment: fixed;
}
h1, h2, h3 { font-family: var(--font-display); font-weight: 600; letter-spacing: -0.01em; margin: 0; }
p { margin: 0; }
::selection { background: var(--signal-dim); color: var(--signal-strong); }
.mono { font-family: var(--font-mono); }
.eyebrow {
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  color: var(--text-faint);
}

.topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 16px 28px;
  border-bottom: 1px solid var(--line-soft);
}
.wordmark { display: flex; align-items: center; gap: 10px; }
.wordmark .dot {
  width: 8px; height: 8px; border-radius: 50%;
  background: var(--signal);
  box-shadow: 0 0 12px 1px var(--signal-line);
}
.wordmark span { font-family: var(--font-display); font-weight: 600; font-size: 15px; letter-spacing: 0.03em; }
.status-pill {
  display: inline-flex; align-items: center; gap: 7px;
  font-family: var(--font-mono); font-size: 12px; color: var(--text-dim);
  background: var(--surface-2); border: 1px solid var(--line);
  padding: 6px 12px; border-radius: 999px; white-space: nowrap;
}
.status-pill .indicator { width: 7px; height: 7px; border-radius: 50%; background: var(--text-faint); }
.status-pill.is-up .indicator { background: var(--good); box-shadow: 0 0 8px 0 rgba(79, 209, 165, 0.6); }
.status-pill.is-down .indicator { background: var(--text-faint); }

.signal-strip {
  position: relative; height: 26px; overflow: hidden;
  border-bottom: 1px solid var(--line-soft);
  background: repeating-linear-gradient(90deg, var(--line-soft) 0 1px, transparent 1px 46px);
  background-position: 8px 0;
}
.signal-strip .packet {
  position: absolute; top: 50%; transform: translateY(-50%);
  width: 14px; height: 4px; border-radius: 2px;
  background: var(--text-faint); opacity: 0.55; animation: drift linear infinite;
}
.signal-strip .packet.is-signal {
  background: var(--signal); box-shadow: 0 0 8px 0 var(--signal-line);
  opacity: 0.95; height: 5px; width: 20px;
}
@keyframes drift { from { left: -6%; } to { left: 106%; } }
@media (prefers-reduced-motion: reduce) { .signal-strip .packet { animation: none; display: none; } }

main { max-width: 880px; margin: 0 auto; padding: 24px 20px 60px; display: flex; flex-direction: column; gap: 16px; }

.panel { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); }
.panel-header {
  display: flex; align-items: center; justify-content: space-between;
  padding: 18px 20px; border-bottom: 1px solid var(--line-soft);
}
.panel-header h2 { font-size: 14px; letter-spacing: 0.02em; }
.panel-body { padding: 20px; }

.overview-row { display: flex; gap: 24px; align-items: flex-start; flex-wrap: wrap; }
.stat-grid {
  flex: 1; min-width: 240px;
  display: grid; grid-template-columns: 1fr 1fr; gap: 10px 20px;
}
.stat-item { padding: 2px 0; }
.stat-item .eyebrow { margin-bottom: 4px; }
.stat-value { font-size: 13.5px; color: var(--text); }
.stat-value.mono { font-size: 13px; }

.key-display {
  display: flex; align-items: center; gap: 8px;
  background: var(--surface-2); border: 1px solid var(--line); border-radius: var(--radius-sm);
  padding: 10px 12px; font-family: var(--font-mono); font-size: 12.5px; color: var(--text-dim);
  word-break: break-all; width: 100%;
}

.field { margin-bottom: 16px; }
.field:last-child { margin-bottom: 0; }
.field label { display: block; font-size: 12px; color: var(--text-dim); margin-bottom: 6px; }
.field input, .field textarea {
  width: 100%; background: var(--surface-2); border: 1px solid var(--line); border-radius: var(--radius-sm);
  padding: 10px 12px; font-size: 14px; font-family: inherit; color: inherit;
  transition: border-color 0.15s var(--ease), background 0.15s var(--ease);
}
.field input:focus, .field textarea:focus { outline: none; border-color: var(--signal); background: var(--surface-3); }
.field-hint { font-size: 11.5px; color: var(--text-faint); margin-top: 6px; line-height: 1.5; }
.field-row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.field textarea { font-family: var(--font-mono); font-size: 13px; line-height: 1.6; resize: vertical; }
.check { display: flex; align-items: center; gap: 10px; font-size: 14px; color: var(--text); cursor: pointer; }
.check input { width: 16px; height: 16px; accent-color: var(--signal); margin: 0; }
.btn-row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
.rot-log { margin-top: 16px; border-top: 1px solid var(--line-soft); padding-top: 12px; }
.rot-log .row {
  display: grid; grid-template-columns: 112px 1fr; gap: 12px;
  font-family: var(--font-mono); font-size: 12px; color: var(--text-dim);
  padding: 4px 0; border-bottom: 1px dashed var(--line-soft);
}
.rot-log .row:last-child { border-bottom: 0; }
.rot-log .row .when { color: var(--text-faint); }
.rot-log .row .bad { color: var(--danger-strong); }
.rot-log .row .ok { color: var(--good); }
.rot-log .row .note { color: var(--text-faint); }
.hint-error { color: var(--danger-strong); }
.apply-status { font-family: var(--font-mono); font-size: 12px; color: var(--text-dim); }
.apply-status.is-error { color: var(--danger-strong); }
.apply-status.is-ok { color: var(--good); }

/* Атрибут hidden должен побеждать display у компонентов (.btn - inline-flex),
   иначе скрытая кнопка «Обновить сейчас» остаётся видимой. Как в панели. */
[hidden] { display: none !important; }

.btn {
  appearance: none; border: 1px solid var(--line); background: var(--surface-2); color: var(--text);
  font-family: var(--font-body); font-size: 13.5px; font-weight: 500; padding: 9px 16px;
  border-radius: var(--radius-sm); cursor: pointer; display: inline-flex; align-items: center; gap: 8px;
  transition: border-color 0.15s var(--ease), background 0.15s var(--ease), transform 0.1s var(--ease);
}
.btn:hover { border-color: #3a4150; background: var(--surface-3); }
.btn:active { transform: translateY(1px); }
.btn-primary { background: var(--signal); border-color: var(--signal); color: #201203; font-weight: 600; }
.btn-primary:hover { background: var(--signal-strong); border-color: var(--signal-strong); }
.btn-danger { color: var(--danger-strong); }
.btn-danger:hover { background: var(--danger-dim); border-color: rgba(229, 72, 77, 0.4); }
.btn-sm { padding: 6px 11px; font-size: 12.5px; }

.chart-wrap { position: relative; }
canvas.chart-canvas { width: 100%; height: 140px; display: block; }
.chart-legend { display: flex; gap: 20px; margin-top: 14px; flex-wrap: wrap; }
.legend-item { display: flex; align-items: center; gap: 7px; font-family: var(--font-mono); font-size: 12px; color: var(--text-dim); }
.legend-dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
.legend-dot.up { background: var(--signal); box-shadow: 0 0 8px 0 var(--signal-line); }
.legend-dot.down { background: var(--good); box-shadow: 0 0 7px 0 rgba(79, 209, 165, 0.6); }
.legend-value { color: var(--text); font-weight: 600; }
.chart-empty { color: var(--text-faint); font-size: 12.5px; text-align: center; padding: 46px 0; }
</style></head>
<body>

<header class="topbar">
  <div class="wordmark"><span class="dot"></span><span>@@APP_NAME@@ &middot; @@APP_CODENAME@@</span></div>
  <div style="display:flex;align-items:center;gap:12px">
    <span id="status-pill" class="status-pill"><span class="indicator"></span><span id="status-pill-text">@@STATUS_TEXT@@</span></span>
    <button type="button" id="upd-top-btn" class="btn btn-primary btn-sm" hidden onclick="document.getElementById('upd-box').scrollIntoView({ behavior: 'smooth', block: 'center' })">Доступно обновление</button>
    <form method="post" action="/logout" style="margin:0"><button type="submit" class="btn btn-sm">Выйти</button></form>
  </div>
</header>

<div class="signal-strip" id="signal-strip" aria-hidden="true"></div>

<main>

  <div class="panel">
    <div class="panel-header"><h2>Обзор</h2></div>
    <div class="panel-body">
      <div class="overview-row">
        <div class="stat-grid">
          <div class="stat-item"><span class="eyebrow">SNI</span><div class="stat-value mono">@@SNI@@</div>@@SNI_GRACE@@</div>
          <div class="stat-item"><span class="eyebrow">Camouflage dest</span><div class="stat-value mono">@@DEST@@</div></div>
          <div class="stat-item"><span class="eyebrow">Порт</span><div class="stat-value mono">@@PORT@@</div></div>
          <div class="stat-item"><span class="eyebrow">xray</span><div class="stat-value" id="stat-xray">@@XRAY_STATUS@@</div></div>
          <div class="stat-item"><span class="eyebrow">Подключений</span><div class="stat-value mono" id="stat-connect-count">@@CONNECT_COUNT@@</div></div>
          <div class="stat-item"><span class="eyebrow">Последнее</span><div class="stat-value mono" id="stat-last-connect">@@LAST_CONNECT@@</div></div>
          <div class="stat-item"><span class="eyebrow">IP клиента</span><div class="stat-value mono" id="stat-client-ip">@@CLIENT_IP@@</div></div>
          <div class="stat-item"><span class="eyebrow">Всего трафика</span><div class="stat-value mono" id="stat-traffic-total">@@TRAFFIC_TOTAL@@</div></div>
          <div class="stat-item"><span class="eyebrow">Версия</span><div class="stat-value mono" title="@@BUILD_TITLE@@">@@BUILD_VERSION@@</div></div>
        </div>
      </div>
      <div class="field" style="margin-top:20px; margin-bottom:0;">
        <label>Токен синхронизации</label>
        <div class="key-display" id="sync-token" onclick="selectText(this)">@@SYNC_TOKEN@@</div>
        <p class="field-hint">
          Вставьте его в панель первого сервера — вкладка «Сервер», блок «Каскад».
          Тогда SNI и camouflage dest не нужно держать одинаковыми вручную:
          меняете их здесь, панель забирает изменение сама.
          Ссылка подключения и QR-код здесь намеренно не показываются: в ссылке
          лежит UUID, то есть готовый доступ к этому релею, а для связки узлов
          достаточно токена.
          <button type="button" class="btn btn-sm" style="margin-left:8px;"
                  onclick="rotateToken()">Сменить</button>
        </p>
      </div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-header">
      <h2>Трафик</h2>
      <span class="eyebrow" id="chart-range-label">последний час</span>
    </div>
    <div class="panel-body">
      <div class="chart-wrap">
        <canvas class="chart-canvas" id="traffic-chart"></canvas>
        <div class="chart-empty" id="chart-empty" hidden>ещё нет данных — соберём график за пару минут</div>
      </div>
      <div class="chart-legend">
        <span class="legend-item"><span class="legend-dot up"></span>исходящий (к клиенту) <span class="legend-value" id="legend-up">—</span></span>
        <span class="legend-item"><span class="legend-dot down"></span>входящий (от клиента) <span class="legend-value" id="legend-down">—</span></span>
      </div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-header"><h2>Настройки маскировки</h2></div>
    <div class="panel-body">
      <form method="post" action="/api/settings">
        <div class="field-row">
          <div class="field">
            <label for="f-dest">Camouflage dest (host:port реального TLS-сайта)</label>
            <input id="f-dest" type="text" name="dest" value="@@DEST_RAW@@" required>
          </div>
          <div class="field">
            <label for="f-sni">SNI (обычно = хосту из dest)</label>
            <input id="f-sni" type="text" name="sni" value="@@SNI_RAW@@" required>
          </div>
        </div>
        <button type="submit" class="btn btn-primary">Сохранить и применить</button>
      </form>
    </div>
  </div>

  <div class="panel">
    <div class="panel-header">
      <h2>Ротация маскировки</h2>
      <span class="eyebrow" id="rot-next">@@ROT_NEXT@@</span>
    </div>
    <div class="panel-body">
      <form method="post" action="/api/rotation">
        <div class="field-row">
          <div class="field">
            <label class="check"><input type="checkbox" name="enabled" @@ROT_ENABLED@@> Менять SNI и dest по расписанию</label>
            <p class="field-hint">
              Следующий хост выбирается случайно из пула и объявляется заранее:
              панель первого сервера узнаёт момент смены через синхронизацию и
              приходит за новыми параметрами через несколько секунд после него.
            </p>
          </div>
          <div class="field">
            <label for="f-rot-mode">Расписание</label>
            <select id="f-rot-mode" name="mode" onchange="rotModeChanged()">@@ROT_MODE_OPTIONS@@</select>
          </div>
        </div>
        <div class="field" id="rot-interval-fields">
          <label for="f-hours">Интервал, часов</label>
          <input id="f-hours" type="number" name="interval_hours" min="1" max="168" value="@@ROT_HOURS@@" required>
        </div>
        <div id="rot-daily-fields">
          <div class="field-row">
            <div class="field">
              <label for="f-rot-period">Период</label>
              <select id="f-rot-period" name="period_hours">@@ROT_PERIOD_OPTIONS@@</select>
            </div>
            <div class="field">
              <label for="f-rot-at">Время смены</label>
              <input id="f-rot-at" type="time" name="at_time" value="@@ROT_AT_TIME@@" required>
            </div>
          </div>
          <div class="field">
            <label for="f-rot-tz">Часовой пояс</label>
            <input id="f-rot-tz" name="tz" value="@@ROT_TZ@@" list="rot-tz-list" required>
            <datalist id="rot-tz-list">
              <option value="Europe/Moscow"><option value="Europe/Berlin"><option value="Europe/London">
              <option value="Asia/Yekaterinburg"><option value="Asia/Novosibirsk"><option value="UTC">
            </datalist>
            <p class="field-hint">IANA-имя. При переводе часов смена остаётся в то же местное время.</p>
          </div>
        </div>
        <div class="field">
          <label for="f-pool">Пул хостов — по одному в строке</label>
          <textarea id="f-pool" name="pool" rows="6">@@ROT_POOL@@</textarea>
          <p class="field-hint">
            Перед каждой сменой хост проверяется отсюда: TLS 1.3, h2, цепочка
            сертификатов короче лимита REALITY (8 КБ) и рукопожатие до хоста не
            дольше @@DEST_MAX_MS@@ мс — эту задержку релей повторяет на каждое
            соединение клиента, поэтому далёкий хост замедляет всех. Не прошедший
            пропускается.
            После смены прежний SNI принимается ещё 15 минут, поэтому каскад
            не рвётся: панель первого сервера переходит на новый на ближайшем
            опросе, а «Сменить сейчас» безопасно нажимать в любой момент.
          </p>
        </div>
        <div class="btn-row">
          <button type="submit" class="btn btn-primary">Сохранить</button>
          <button type="button" class="btn" id="rot-now-btn" onclick="rotateNow()">Сменить сейчас</button>
          <button type="button" class="btn" id="rot-check-btn" onclick="checkPool()">Проверить пул</button>
        </div>
      </form>
      <p class="field-hint hint-error" id="rot-error">@@ROT_ERROR@@</p>
      <div class="rot-log" id="rot-check" hidden></div>
      <div class="rot-log" id="rot-history">@@ROT_HISTORY@@</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-header">
      <h2>Версия и обновления</h2>
      <span class="eyebrow" id="upd-version-chip">—</span>
    </div>
    <div class="panel-body">
      <div class="key-display" id="upd-summary" style="display:block;white-space:pre-wrap">—</div>
      <div id="upd-box" class="field-hint" hidden style="margin-top:10px">
        <span class="eyebrow">Доступно обновление</span>
        <div id="upd-text" style="margin:6px 0 8px"></div>
        <pre id="upd-notes" class="key-display" style="display:block;white-space:pre-wrap;max-height:180px;overflow:auto;margin:0 0 10px" hidden></pre>
        Обновление — это перезапуск релея: каскад с первого сервера и его
        клиенты отвалятся на полминуты и переподключатся сами. Если новая
        версия не поднимется, агент вернёт прежнюю.
      </div>
      <p class="field-hint" id="upd-hint" style="margin:10px 0"></p>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
        <button type="button" class="btn btn-primary btn-sm" id="upd-apply-btn" hidden onclick="applyUpdate()">Обновить сейчас</button>
        <button type="button" class="btn btn-sm" id="upd-check-btn" onclick="checkUpdate()">Проверить обновления</button>
        <span id="upd-status" class="apply-status"></span>
      </div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-header">
      <h2>WARP</h2>
      <span class="eyebrow">@@WARP_HEADLINE@@</span>
    </div>
    <div class="panel-body">
      <p class="field-hint">
        Второй выход через Cloudflare WARP. Сайты из списка видят адрес Cloudflare
        вместо сети хостера релея: это помогает там, где режут именно сеть хостера,
        а не страну. Остальной трафик идёт напрямую. Если WARP перестаёт отвечать,
        домены временно идут напрямую, а при восстановлении возвращаются в WARP.
      </p>
      <div class="btn-row" @@WARP_CONNECT_HIDDEN@@>
        <button type="button" class="btn btn-primary" id="warp-connect-btn" onclick="warpConnect()">Подключить</button>
      </div>
      <form method="post" action="/api/warp" @@WARP_FORM_HIDDEN@@>
        <div class="field">
          <label class="check"><input type="checkbox" name="enabled" @@WARP_ENABLED@@> Пускать домены из списка через WARP</label>
          <label class="check"><input type="checkbox" name="dns" @@WARP_DNS@@> Резолвить DNS через WARP (DoH 1.1.1.1): резолвер не видит хостера релея</label>
        </div>
        <div class="field">
          <label for="f-warp-domains">Домены - по одному в строке (поддомены включаются)</label>
          <textarea id="f-warp-domains" name="domains" rows="10">@@WARP_DOMAINS@@</textarea>
        </div>
        <div class="btn-row">
          <button type="submit" class="btn btn-primary">Сохранить и применить</button>
          <button type="button" class="btn" id="warp-check-btn" onclick="warpCheck()">Проверить</button>
          <button type="button" class="btn btn-danger" onclick="warpDisconnect()">Отключить</button>
        </div>
      </form>
      <p class="field-hint hint-error">@@WARP_ERROR@@</p>
    </div>
  </div>

  <div class="panel">
    <div class="panel-header"><h2>Управление</h2></div>
    <div class="panel-body">
      <button class="btn btn-danger btn-sm" onclick="if(confirm('Перезапустить контейнер?')){fetch('/api/restart',{method:'POST'}).then(()=>setTimeout(()=>location.reload(),4000))}">Перезапустить контейнер</button>
    </div>
  </div>

</main>

<script>
// Сессия истекла - любой запрос к API получит 401: уводим на форму входа,
// а не показываем молча пустые цифры.
(() => {
  const nativeFetch = window.fetch.bind(window);
  window.fetch = async (...args) => {
    const r = await nativeFetch(...args);
    if (r.status === 401) location.href = "/login";
    return r;
  };
})();
function fmtWhen(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d)) return iso;  // штамп сборки бывает «unknown»
  return d.toLocaleString([], { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
}
function localizeTimes() {
  // Сервер отдаёт UTC; человеку удобнее видеть своё время.
  document.querySelectorAll("[data-iso]").forEach(el => { el.textContent = fmtWhen(el.dataset.iso); });
}
async function warpConnect() {
  const btn = document.getElementById("warp-connect-btn");
  btn.disabled = true; btn.textContent = "Регистрирую в Cloudflare…";
  try {
    const r = await fetch("/api/warp/connect", { method: "POST" });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) alert(j.detail || ("Ошибка " + r.status));
    else if (j.error) alert(j.error);
  } finally {
    setTimeout(() => location.reload(), 2500);
  }
}
async function warpCheck() {
  const btn = document.getElementById("warp-check-btn");
  btn.disabled = true; btn.textContent = "Проверяю…";
  try {
    const r = await fetch("/api/warp/check", { method: "POST" });
    const j = await r.json().catch(() => ({}));
    alert(j.error ? j.error : ("WARP работает, выход " + (j.exit_ip || "?")));
  } finally {
    location.reload();
  }
}
async function warpDisconnect() {
  if (!confirm("Отключить WARP и удалить устройство в Cloudflare?")) return;
  await fetch("/api/warp/disconnect", { method: "POST" });
  setTimeout(() => location.reload(), 2000);
}
async function rotateNow() {
  const btn = document.getElementById("rot-now-btn");
  btn.disabled = true; btn.textContent = "Проверяю и переключаю…";
  try {
    const r = await fetch("/api/rotation/now", { method: "POST" });
    if (!r.ok) { const e = await r.json().catch(() => ({})); alert(e.detail || ("Ошибка " + r.status)); }
  } finally {
    setTimeout(() => location.reload(), 1500);
  }
}
async function checkPool() {
  const btn = document.getElementById("rot-check-btn");
  const box = document.getElementById("rot-check");
  btn.disabled = true; btn.textContent = "Проверяю…";
  box.hidden = false; box.innerHTML = '<div class="row"><span class="when">пул</span><span>идёт проверка каждого хоста…</span></div>';
  try {
    const rows = await (await fetch("/api/rotation/check", { method: "POST" })).json();
    box.innerHTML = rows.map(r => {
      const detail = r.ok
        ? `<span class="ok">годится</span> · ${r.tls} · ${r.alpn} · сертификаты ${r.cert_bytes} Б · ${r.ms} мс`
        : `<span class="bad">не годится</span> · ${r.error || ""}`;
      return `<div class="row"><span class="when">${r.host}</span><span>${detail}</span></div>`;
    }).join("");
  } catch (e) {
    box.innerHTML = '<div class="row"><span class="when">пул</span><span class="bad">проверка не удалась</span></div>';
  } finally {
    btn.disabled = false; btn.textContent = "Проверить пул";
  }
}
document.addEventListener("DOMContentLoaded", localizeTimes);
function selectText(el) {
  const range = document.createRange();
  range.selectNodeContents(el);
  const sel = window.getSelection();
  sel.removeAllRanges();
  sel.addRange(range);
}

async function rotateToken() {
  if (!confirm("Сменить токен? Панель, которая синхронизируется с этим релеем, "
             + "перестанет получать обновления, пока вы не впишете новый токен.")) return;
  try {
    const res = await fetch("/api/sync/rotate", { method: "POST" });
    const data = await res.json();
    document.getElementById("sync-token").textContent = data.sync_token;
  } catch (e) {
    alert("Не удалось сменить токен: " + e.message);
  }
}

function humanBytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  n = Math.max(0, n);
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n.toFixed(0) : n.toFixed(1)) + " " + units[i];
}
function humanRate(bps) { return humanBytes(bps) + "/s"; }

// --------------------------------------------------------- signal strip ----
(function initSignalStrip() {
  const strip = document.getElementById("signal-strip");
  const COUNT = 14;
  for (let i = 0; i < COUNT; i++) {
    const p = document.createElement("div");
    p.className = "packet";
    p.style.top = (14 + Math.random() * 70) + "%";
    p.style.animationDuration = (6 + Math.random() * 10) + "s";
    p.style.animationDelay = (-Math.random() * 12) + "s";
    strip.appendChild(p);
  }
})();

// -------------------------------------------------------------- status ----
async function pollStatus() {
  try {
    const r = await fetch("/api/status", { cache: "no-store" });
    const s = await r.json();
    const pill = document.getElementById("status-pill");
    const pillText = document.getElementById("status-pill-text");
    if (s.connected) {
      pill.classList.add("is-up"); pill.classList.remove("is-down");
      pillText.textContent = "подключено";
    } else {
      pill.classList.add("is-down"); pill.classList.remove("is-up");
      pillText.textContent = "ожидание подключения";
    }
    document.getElementById("stat-xray").textContent = s.xray_running ? "работает" : "остановлен";
    document.getElementById("stat-connect-count").textContent = s.connect_count;
    document.getElementById("stat-last-connect").textContent = s.last_connect || "—";
    document.getElementById("stat-client-ip").textContent = s.last_client_ip || "—";
    document.getElementById("stat-traffic-total").textContent = humanBytes(s.traffic_uplink + s.traffic_downlink);
  } catch (e) { /* сеть моргнула — подождём следующего тика */ }
}

// --------------------------------------------------------------- chart ----
const chartState = { hist: [] };

async function pollHistory() {
  try {
    const r = await fetch("/api/traffic-history", { cache: "no-store" });
    chartState.hist = await r.json();
    drawChart();
  } catch (e) { /* сеть моргнула — подождём следующего тика */ }
}

function drawChart() {
  const canvas = document.getElementById("traffic-chart");
  const empty = document.getElementById("chart-empty");
  const hist = chartState.hist;

  // cumulative counters -> per-interval rate series
  const upRates = [], downRates = [];
  for (let i = 1; i < hist.length; i++) {
    const dt = (new Date(hist[i].t) - new Date(hist[i - 1].t)) / 1000;
    if (dt <= 0) continue;
    upRates.push(Math.max(0, (hist[i].up - hist[i - 1].up) / dt));
    downRates.push(Math.max(0, (hist[i].down - hist[i - 1].down) / dt));
  }

  const lastUp = upRates.length ? upRates[upRates.length - 1] : 0;
  const lastDown = downRates.length ? downRates[downRates.length - 1] : 0;
  document.getElementById("legend-up").textContent = humanRate(lastUp);
  document.getElementById("legend-down").textContent = humanRate(lastDown);

  if (upRates.length < 2) {
    empty.hidden = false;
    canvas.style.visibility = "hidden";
    return;
  }
  empty.hidden = true;
  canvas.style.visibility = "visible";

  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth || canvas.parentElement.clientWidth;
  const h = canvas.clientHeight || 140;
  canvas.width = w * dpr;
  canvas.height = h * dpr;
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);

  const maxVal = Math.max(1, ...upRates, ...downRates) * 1.15;
  const stepX = w / (upRates.length - 1);
  const toY = (v) => h - 6 - (v / maxVal) * (h - 14);

  // faint horizontal gridlines
  ctx.strokeStyle = "rgba(255,255,255,0.05)";
  ctx.lineWidth = 1;
  for (let g = 1; g <= 3; g++) {
    const y = Math.round(h - (g / 4) * h) + 0.5;
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
  }

  function drawSeries(series, strokeColor, fillColor) {
    ctx.beginPath();
    series.forEach((v, idx) => {
      const x = idx * stepX, y = toY(v);
      if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.lineTo((series.length - 1) * stepX, h);
    ctx.lineTo(0, h);
    ctx.closePath();
    ctx.fillStyle = fillColor;
    ctx.fill();

    ctx.beginPath();
    series.forEach((v, idx) => {
      const x = idx * stepX, y = toY(v);
      if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 1.6;
    ctx.stroke();
  }

  drawSeries(downRates, "#4fd1a5", "rgba(79, 209, 165, 0.14)");
  drawSeries(upRates, "#ff9f45", "rgba(255, 159, 69, 0.14)");
}

// ------------------------------------------------------------- update ----
// Логика та же, что в панели (amneziawg-panel/static/app.js, «Обновление
// самой панели») - правьте оба места.
const UPDATE_CHECK_INTERVAL_MS = 60 * 60 * 1000; // раз в час, пока открыта вкладка
let updateCheckTimer = null;
let updateState = null;
let updateBusy = false;   // пока ждём перезапуска - фоновый опрос не трогает статус

function renderUpdate(st) {
  updateState = st;
  const cur = st.current || {};
  document.getElementById("upd-version-chip").textContent = cur.version || "dev";
  document.getElementById("upd-summary").textContent =
    `NOISEFLOOR ${cur.version || "dev"}  (коммит ${cur.sha || "?"}, собрано ${fmtWhen(cur.date)})\n` +
    `xray ${(st.components || {}).xray || "?"}`;
  const box = document.getElementById("upd-box");
  const topBtn = document.getElementById("upd-top-btn");
  const apply = document.getElementById("upd-apply-btn");
  const hint = document.getElementById("upd-hint");
  const status = document.getElementById("upd-status");
  status.classList.remove("is-error", "is-ok");
  if (st.available && st.latest) {
    const l = st.latest;
    document.getElementById("upd-text").textContent =
      `${l.version}${l.date ? " от " + fmtWhen(l.date) : ""} — канал «${st.channel}». Подробности: ${l.url}`;
    const notes = document.getElementById("upd-notes");
    notes.textContent = l.notes || ""; notes.hidden = !l.notes;
    box.hidden = false;
    topBtn.hidden = false;
    topBtn.title = `Доступна версия ${l.version}`;
    apply.hidden = !st.agent_available;
    hint.textContent = st.agent_available ? "" :
      "На хосте нет агента обновлений: запустите установщик заново или выполните на сервере  " +
      "docker compose pull && docker compose up -d";
  } else {
    box.hidden = true; topBtn.hidden = true; apply.hidden = true;
    hint.textContent = st.check_error ? "" :
      `Обновлений нет — канал «${st.channel}»${st.checked_at ? ", проверено " + fmtWhen(st.checked_at) : ""}.`;
  }
  if (st.pending) {
    status.textContent = "агент обновляет — релей перезапустится через полминуты";
    apply.disabled = true;
  } else if (st.check_error) {
    status.textContent = st.check_error;
    status.classList.add("is-error");
    apply.disabled = false;
  } else if (st.last_result) {
    const r = st.last_result;
    const when = r.finished_at ? fmtWhen(r.finished_at) : "";
    if (r.ok) {
      status.textContent = `последнее обновление прошло успешно ${when}`;
      status.classList.add("is-ok");
    } else {
      status.textContent = `последнее обновление не удалось ${when}: ${r.message || ""}` +
        (r.rolled_back ? " (возвращена прежняя версия)" : "");
      status.classList.add("is-error");
    }
    apply.disabled = false;
  } else {
    status.textContent = "";
    apply.disabled = false;
  }
}
async function loadUpdate(force) {
  clearTimeout(updateCheckTimer);
  updateCheckTimer = setTimeout(() => loadUpdate(false), UPDATE_CHECK_INTERVAL_MS);
  try {
    const r = force
      ? await fetch("/api/update/check", { method: "POST" })
      : await fetch("/api/update", { cache: "no-store" });
    if (r.status === 401) { location.href = "/login"; return; }
    if (!r.ok) throw new Error("HTTP " + r.status);
    renderUpdate(await r.json());
  } catch (e) {
    if (force) {
      const status = document.getElementById("upd-status");
      status.textContent = "не удалось проверить: " + e.message;
      status.classList.add("is-error");
    }
    /* фоновая проверка молчит: она не должна мешать работе страницы */
  }
}
async function checkUpdate() {
  const btn = document.getElementById("upd-check-btn");
  btn.disabled = true; btn.textContent = "Проверяю…";
  try { await loadUpdate(true); }
  finally { btn.disabled = false; btn.textContent = "Проверить обновления"; }
}
async function applyUpdate() {
  const l = updateState && updateState.latest;
  if (!confirm(`Обновить релей до ${l ? l.version : "latest"}? Релей перезапустится — каскад с первого ` +
               "сервера и его клиенты отвалятся примерно на полминуты. При неудаче агент вернёт прежнюю версию.")) return;
  const btn = document.getElementById("upd-apply-btn");
  const status = document.getElementById("upd-status");
  btn.disabled = true;
  status.classList.remove("is-error", "is-ok");
  try {
    const r = await fetch("/api/update/apply", { method: "POST" });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.detail || ("HTTP " + r.status));
    status.textContent = d.message;
    // Релей сейчас перезапустится; опрашиваем, пока не вернётся новый.
    pollUntilBack();
  } catch (e) {
    status.textContent = "ошибка: " + e.message;
    status.classList.add("is-error");
    btn.disabled = false;
  }
}
function pollUntilBack() {
  updateBusy = true;
  const started = Date.now();
  const tick = async () => {
    if (Date.now() - started > 4 * 60 * 1000) { updateBusy = false; return; }
    try {
      const r = await fetch("/api/update", { cache: "no-store" });
      if (r.ok) {
        const st = await r.json();
        if (!st.pending) {
          // Новый образ - новая страница (версия в шапке, шаблон): перечитываем целиком.
          location.reload();
          return;
        }
      }
    } catch (e) { /* релей перезапускается */ }
    setTimeout(tick, 5000);
  };
  setTimeout(tick, 8000);
}

function rotModeChanged() {
  const daily = document.getElementById("f-rot-mode").value === "daily";
  document.getElementById("rot-daily-fields").style.display = daily ? "" : "none";
  document.getElementById("rot-interval-fields").style.display = daily ? "none" : "";
}

rotModeChanged();
pollStatus(); pollHistory(); loadUpdate(false);
setInterval(pollStatus, 4000);
setInterval(pollHistory, 5000);
window.addEventListener("resize", drawChart);
</script>
</body></html>"""


def _when(iso: str | None) -> str:
    """Момент времени для страницы: отдаём ISO в data-атрибуте, скрипт
    покажет его в часовом поясе того, кто смотрит."""
    if not iso:
        return "—"
    return f'<span data-iso="{html.escape(iso, quote=True)}">{html.escape(iso[:16].replace("T", " "))} UTC</span>'


def sni_grace_html(creds: dict) -> str:
    now = datetime.now(timezone.utc)
    parts = [f'{html.escape(g["sni"])} до {_when(g["until"])}' for g in _grace_entries(creds, now)]
    if not parts:
        return ""
    return f'<div class="field-hint">ещё принимается: {"; ".join(parts)}</div>'


def rotation_local(rot: dict) -> str | None:
    """Следующая смена в выбранном поясе: в режиме daily время задано в нём."""
    zone = load_zone(rot["tz"])
    if not rot["next_at"] or not zone:
        return None
    return datetime.fromisoformat(rot["next_at"]).astimezone(zone).strftime("%d.%m %H:%M")


def rotation_headline(rot: dict) -> str:
    if not rot["enabled"]:
        return "выключена"
    local = rotation_local(rot) if rot["mode"] == "daily" else None
    when = f'{local} ({html.escape(rot["tz"])})' if local else _when(rot["next_at"])
    if rot["next_sni"] and rot["next_at"]:
        return f'следующая: {when} → {html.escape(rot["next_sni"])}'
    if rot["next_at"]:
        return f'следующая попытка: {when}'
    return "план ещё не составлен"


def rotation_history_html(rot: dict) -> str:
    rows = []
    for item in rot["history"]:
        if item.get("ok"):
            text = (f'<span class="ok">{html.escape(item.get("from") or "—")} → {html.escape(item.get("sni") or "—")}</span>'
                    f' · {html.escape(item.get("reason") or "")}')
        else:
            text = f'<span class="bad">смена не удалась</span> · {html.escape(item.get("reason") or "")}'
        if item.get("note"):
            text += f' <span class="note">— {html.escape(item["note"])}</span>'
        rows.append(f'<div class="row"><span class="when">{_when(item.get("at"))}</span><span>{text}</span></div>')
    return "".join(rows) or '<div class="row"><span class="when">журнал</span><span class="note">смен ещё не было</span></div>'


LOGIN_TEMPLATE = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Вход &middot; @@APP_NAME@@</title>
<link rel="icon" href="data:," />
<style>@@CSS@@
.login-wrap { max-width: 360px; margin: 12vh auto 0; padding: 0 16px; }
.login-wrap label { display: block; font-size: 12px; color: var(--text-dim); margin: 14px 0 6px; }
.login-wrap input { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px;
  border: 1px solid var(--line); background: var(--surface-2); color: var(--text); font: inherit; }
.login-wrap .btn { width: 100%; margin-top: 18px; justify-content: center; }
.login-error { color: var(--danger); font-size: 13px; margin-top: 12px; }
</style></head>
<body>
<div class="login-wrap">
  <div class="wordmark" style="margin-bottom:18px"><span class="dot"></span><span>@@APP_NAME@@ &middot; @@APP_CODENAME@@</span></div>
  <div class="panel"><div class="panel-body">
    <form method="post" action="/login" autocomplete="on">
      <label for="u">Логин</label>
      <input id="u" name="username" autocomplete="username" required autofocus />
      <label for="p">Пароль</label>
      <input id="p" name="password" type="password" autocomplete="current-password" required />
      <button type="submit" class="btn">Войти</button>
      @@ERROR@@
    </form>
  </div></div>
</div>
</body></html>"""


def _page_css() -> str:
    start = PAGE_TEMPLATE.index("<style>") + len("<style>")
    return PAGE_TEMPLATE[start:PAGE_TEMPLATE.index("</style>")]


def render_login(error: str = "") -> str:
    page = LOGIN_TEMPLATE.replace("@@CSS@@", _page_css())
    page = page.replace("@@APP_NAME@@", html.escape(APP_NAME)).replace("@@APP_CODENAME@@", html.escape(APP_CODENAME))
    err = f'<div class="login-error">{html.escape(error)}</div>' if error else ""
    return page.replace("@@ERROR@@", err)


@app.get(LOGIN_PATH, response_class=HTMLResponse)
def login_page(request: Request):
    if session_valid(request.cookies.get(SESSION_COOKIE)):
        return RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)
    return HTMLResponse(render_login(), headers={"Cache-Control": "no-store"})


@app.post(LOGIN_PATH)
def login_submit(request: Request, username: str = Form(""), password: str = Form("")):
    wait = login_blocked(request)
    if wait:
        return HTMLResponse(render_login(f"Слишком много неудачных попыток. Повторите через {wait} с."),
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS)
    if not credentials_ok(username.strip(), password):
        register_failed_login(request)
        return HTMLResponse(render_login("Неверный логин или пароль"),
                            status_code=status.HTTP_401_UNAUTHORIZED)
    response = RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(SESSION_COOKIE, make_session(), max_age=SESSION_TTL_SECONDS,
                        httponly=True, secure=True, samesite="strict", path="/")
    return response


@app.post(LOGOUT_PATH)
def logout():
    response = RedirectResponse(LOGIN_PATH, status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return response


@app.get("/", response_class=HTMLResponse)
def index(response: Response):
    # Страница собирается на лету, но без этого заголовка браузер вправе
    # показать свою старую копию — и после обновления образа человек видит
    # прежний интерфейс, не понимая почему.
    response.headers["Cache-Control"] = "no-cache"
    with state_lock:
        s = dict(state)
    creds = json.loads(CREDS_FILE.read_text()) if CREDS_FILE.exists() else {}
    rot = get_rotation(creds)
    warp = get_warp(creds)
    # current_host() здесь больше не зовём: при пустом PUBLIC_HOST он ходил
    # к ifconfig.me при КАЖДОМ открытии страницы, а страница опрашивается
    # дашбордом каждые несколько секунд. Ссылка на странице больше не нужна: она содержит UUID, то есть
    # готовый доступ к релею. Получить её при необходимости можно через
    # /api/status — там она под паролем администратора.
    status_text = "подключено" if s["connected"] else "ожидание подключения"
    status_pill_class = "is-up" if s["connected"] else "is-down"
    last = s["last_connect"] or "—"
    ip = s["last_client_ip"] or "—"
    traffic_total = human_bytes(s["traffic_uplink"] + s["traffic_downlink"])

    page_html = PAGE_TEMPLATE
    replacements = {
        "@@APP_NAME@@": APP_NAME,
        "@@APP_CODENAME@@": APP_CODENAME,
        "@@STATUS_TEXT@@": status_text,
        "@@SNI@@": html.escape(creds.get("sni", "-")),
        "@@SNI_GRACE@@": sni_grace_html(creds),
        "@@DEST@@": html.escape(creds.get("dest", "-")),
        "@@PORT@@": str(creds.get("vless_port", "-")),
        "@@XRAY_STATUS@@": "работает" if s["xray_running"] else "остановлен",
        "@@BUILD_VERSION@@": html.escape(build_info()["version"]),
        "@@BUILD_TITLE@@": html.escape(f"коммит {build_info()['sha']}, собрано {build_info()['date']}", quote=True),
        "@@CONNECT_COUNT@@": str(s["connect_count"]),
        "@@LAST_CONNECT@@": html.escape(last),
        "@@CLIENT_IP@@": html.escape(ip),
        "@@TRAFFIC_TOTAL@@": traffic_total,
        "@@SYNC_TOKEN@@": html.escape(creds.get("sync_token", "—")),
        "@@DEST_RAW@@": html.escape(creds.get("dest", ""), quote=True),
        "@@SNI_RAW@@": html.escape(creds.get("sni", ""), quote=True),
        "@@ROT_NEXT@@": rotation_headline(rot),
        "@@ROT_ENABLED@@": "checked" if rot["enabled"] else "",
        "@@ROT_HOURS@@": str(rot["interval_hours"]),
        "@@ROT_MODE_OPTIONS@@": "".join(
            f'<option value="{m}"{" selected" if m == rot["mode"] else ""}>{label}</option>'
            for m, label in (("interval", "По интервалу"), ("daily", "По времени"))),
        "@@ROT_PERIOD_OPTIONS@@": "".join(
            f'<option value="{p}"{" selected" if p == str(rot["period_hours"]) else ""}>Раз в {p} ч</option>'
            for p in ROTATION_DAILY_PERIODS),
        "@@ROT_AT_TIME@@": html.escape(rot["at_time"], quote=True),
        "@@ROT_TZ@@": html.escape(rot["tz"], quote=True),
        "@@ROT_POOL@@": html.escape("\n".join(rot["pool"])),
        "@@DEST_MAX_MS@@": str(DEST_MAX_HANDSHAKE_MS),
        "@@ROT_ERROR@@": html.escape(rot["last_error"] or ""),
        "@@ROT_HISTORY@@": rotation_history_html(rot),
        "@@WARP_HEADLINE@@": warp_headline(warp),
        "@@WARP_CONNECT_HIDDEN@@": "hidden" if warp["account"] else "",
        "@@WARP_FORM_HIDDEN@@": "" if warp["account"] else "hidden",
        "@@WARP_ENABLED@@": "checked" if warp["enabled"] else "",
        "@@WARP_DNS@@": "checked" if warp["dns"] else "",
        "@@WARP_DOMAINS@@": html.escape("\n".join(warp["domains"])),
        "@@WARP_ERROR@@": html.escape(warp["last_error"] or ""),
    }
    for token, value in replacements.items():
        page_html = page_html.replace(token, value)
    # status-pill needs its class set on the initial (pre-JS) paint too
    page_html = page_html.replace('id="status-pill" class="status-pill"',
                                   f'id="status-pill" class="status-pill {status_pill_class}"')
    return page_html
