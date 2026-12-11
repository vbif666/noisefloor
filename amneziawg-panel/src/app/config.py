"""
Централизованные настройки приложения.
Значения читаются из переменных окружения / файла .env (см. .env.example).
"""
from pathlib import Path
import logging
import secrets

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)


# Отпечатки uTLS с ключом X25519MLKEM768: другие xray на REALITY отвергает.
VLESS_MLKEM_FINGERPRINTS = frozenset({"chrome", "safari", "firefox"})


def _get_or_create_secret_key() -> str:
    """
    SECRET_KEY нужен для подписи JWT. Если он не задан явно через .env,
    генерируем случайный один раз и сохраняем в data/secret_key,
    чтобы токены не "слетали" при каждом перезапуске сервиса.
    """
    key_file = DATA_DIR / "secret_key"
    if key_file.exists():
        return key_file.read_text().strip()
    key = secrets.token_hex(32)
    key_file.write_text(key)
    key_file.chmod(0o600)
    return key


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=str(BASE_DIR / ".env"), env_file_encoding="utf-8", extra="ignore")

    # --- Аутентификация панели ---
    secret_key: str = ""
    admin_username: str = "admin"
    admin_password: str = ""  # если пусто — при первом запуске сгенерируется случайный пароль
    access_token_expire_minutes: int = 720  # 12 часов

    # --- База данных ---
    database_url: str = f"sqlite:///{DATA_DIR / 'awg_panel.db'}"

    # --- AmneziaWG / сервер ---
    awg_interface: str = "awg0"
    awg_config_dir: str = "/etc/amnezia/amneziawg"
    egress_interface: str = "eth0"
    live_management_enabled: bool = True
    default_server_address: str = "10.13.13.1/24"
    # 443/UDP вместо стандартного 51820: этот порт почти никогда не блокируют
    # фаерволы/DPI (по нему ходит легитимный QUIC/HTTP3-трафик), поэтому WG-пакеты
    # на нём не выделяются на фоне обычного "как будто HTTPS" трафика.
    default_listen_port: int = 443
    default_dns: str = "1.1.1.1"
    # TCP-порт VLESS для новой установки. install.sh и `noisefloor update` пишут
    # сюда 8443, если 443 на хосте занят чужой программой (fallback.py).
    vless_port: int = Field(default=443, ge=1, le=65535)
    # Минимальная версия клиента для входа VLESS. xray 26.7 без этой настройки
    # пускает на REALITY только Xray-core от v26.3.27, а приложения на sing-box
    # (Hiddify, NekoBox, Karing) представляются как 1.8.0 и получают отказ:
    # «reality verification failed», у пользователя «сбой подключения».
    # Пустая строка - порог xray по умолчанию.
    # Отпечаток TLS (uTLS) в ссылке клиента. xray с v26.9.9 на REALITY отвергает
    # приветствие без постквантового ключа X25519MLKEM768, и отключить это нельзя.
    # Ключ есть только у chrome, safari и firefox. ios, edge, qq, android и random
    # клиент получает «received real certificate» и не подключается.
    # До v1.0.27 здесь стоял ios: приветствие 508 байт влезало в один пакет
    # мобильной сети, а с ключом выходит 1.5-1.9 КБ, и второй пакет мобильный DPI
    # глушил (на 147 так застревали все попытки). Теперь выбора нет, против DPI
    # остаётся фрагментация TLS в клиенте.
    vless_fingerprint: str = Field(default="chrome", pattern=r"^[a-z0-9_]+$")

    @field_validator("vless_fingerprint")
    @classmethod
    def _fingerprint_with_mlkem(cls, value):
        # Старый .env из .env.example задавал ios явно: с ним вход молча
        # перестал бы пускать всех клиентов. Лучше заменить и сказать об этом.
        if value not in VLESS_MLKEM_FINGERPRINTS:
            logging.getLogger(__name__).warning(
                "VLESS_FINGERPRINT=%s не принимает xray на REALITY (нет X25519MLKEM768), в ссылках будет chrome",
                value)
            return "chrome"
        return value
    # VLESS за nginx на 443 (stream + ssl_preread): 443 занят сайтом, а на
    # нестандартных портах мобильный DPI режет приветствия, которые не влезают в
    # один пакет (на 147 с 8443 не проходило ни одной попытки). Тогда вход слушает
    # только 127.0.0.1, принимает PROXY protocol от nginx (адрес клиента не
    # теряется), а в ссылке клиента стоит vless_public_port. См. docs/OPERATIONS.md.
    vless_behind_proxy: bool = False
    vless_public_port: int | None = Field(default=None, ge=1, le=65535)

    @field_validator("vless_public_port", mode="before")
    @classmethod
    def _empty_port_is_unset(cls, value):
        # «VLESS_PUBLIC_PORT=» в .env значит «не задано», а не ошибка запуска.
        return None if isinstance(value, str) and not value.strip() else value
    vless_min_client_ver: str = Field(default="1.8.0", pattern=r"^(\d+\.\d+\.\d+)?$")

    # Docker-шаблон: поднять интерфейс автоматически при старте контейнера,
    # без ручного нажатия "Apply" в панели. Оригинальный (не-docker) деплой
    # на systemd этого не делал — там администратор жал Apply руками после
    # первичной настройки. В контейнере такого шага быть не должно.
    auto_apply_on_start: bool = True

    # Как перехватывать клиентский трафик в каскад:
    #   tproxy   — TCP и UDP, то есть QUIC и DNS тоже идут через каскад.
    #              Единственный режим, в котором каскад делает то, что обещает.
    #   redirect — только TCP (у REDIRECT нет аналога для UDP). Оставлен как
    #              путь отката: UDP при нём уходит напрямую с реальным IP —
    #              а с ним и медиа звонков Telegram/WhatsApp, которые из
    #              РФ режутся.
    #   auto     — tproxy на ядре 6.x+, redirect на старом (там TPROXY для
    #              TCP не работает). Выбирается при каждом старте, так что
    #              после обновления ядра UDP сам возвращается в каскад.
    cascade_intercept_mode: str = "auto"

    # Резать ли клиентам QUIC (UDP/443), пока каскад включён. В режиме
    # redirect UDP в каскад не заворачивается и уходит напрямую с настоящим
    # адресом сервера, а браузер предпочитает QUIC обычному TCP — то есть
    # основная часть трафика шла бы мимо каскада и с чужим IP. В режиме
    # tproxy QUIC едет через каскад поверх TCP-туннеля до релея и грузит
    # страницы в разы медленнее, чем обычный TCP. Отказ по
    # icmp-port-unreachable заставляет браузер сразу взять TCP; задержки
    # при этом не возникает.
    cascade_block_quic: bool = True

    # Заворачивать ли DNS клиентов в каскад в режиме redirect: панель
    # поднимает свой слушатель, запрос уходит наружу по TCP через каскад.
    # По умолчанию выключено: каждый несохранённый в кэше запрос дорожает
    # примерно на один обход каскада, а адрес назначения TCP-соединений и
    # так выбирает релей (вход каскада разбирает домен из TLS/HTTP).
    # Включайте, если важно, чтобы DNS-резолвер не видел адрес сервера.
    cascade_dns_via_cascade: bool = False
    # UDP через каскад одним соединением (mux/XUDP) и кэш DNS клиентов на панели.
    # TCP остаётся без mux и совместим с Vision. Выключено, пока не проверено на
    # настоящей сети.
    cascade_xudp: bool = False
    # VK (vk.ru, OK, CDN, userapi) напрямую с адреса сервера, а не через релей.
    # Действует только при включённом разделении маршрутов: часть подсетей VK
    # geoip российскими не считает, и без списка они уходили в каскад. Для
    # клиентов VLESS тоже. См. vk_direct.py.
    cascade_vk_direct: bool = True
    # Адрес ULA клиентам и быстрый отказ их IPv6 на сервере. Нужно, чтобы
    # приложения не ждали таймаута IPv6. Без IPv6 на хосте не применяется.
    client_ipv6_reject: bool = True
    # Адрес проб через каскад: кнопка «Проверить» и выбор живого релея. Ответ
    # должен быть 204.
    cascade_probe_url: str = "https://www.gstatic.com/generate_204"

    # Канарейка: проба через настоящий туннель из отдельного контейнера.
    # Работает, только если контейнер запущен (см. docker-compose.yml).
    # Уведомления: канал настраивается в интерфейсе. Бот отсюда работает, пока там
    # значения не сохранены.
    notify_telegram_token: str = ""
    notify_telegram_chat_id: str = ""
    notify_interval_seconds: float = 30
    # Сколько новое состояние канарейки и релеев должно продержаться.
    notify_hold_seconds: float = 120
    notify_min_interval_seconds: float = 300
    notify_max_per_hour: int = 20
    notify_telegram_api: str = "https://api.telegram.org"

    canary_enabled: bool = True
    # С каких адресов ждать выход через каскад, через запятую. Пусто - адрес
    # из ссылки на релей. Нужно, если релей выходит в сеть с другого адреса.
    canary_expected_exit_ip: str = ""

    # Откуда панель узнаёт о своих обновлениях:
    #   stable — релизы GitHub (тег vX.Y.Z с заметками). Плашка появляется,
    #            когда автор сознательно выпустил версию.
    #   latest — каждый коммит в master. Свежее, но без гарантий.
    update_channel: str = "stable"

    # Запрещать клиентам видеть друг друга внутри туннеля. Включено по
    # умолчанию: устройства в общем туннеле не должны получать доступ друг
    # к другу просто потому, что подключены к одному серверу.
    #
    # Выключайте осознанно — например, если через этот же туннель ходите
    # с ноутбука на домашнюю машину.
    isolate_clients: bool = True

    def model_post_init(self, __context) -> None:
        if not self.secret_key:
            object.__setattr__(self, "secret_key", _get_or_create_secret_key())


settings = Settings()
