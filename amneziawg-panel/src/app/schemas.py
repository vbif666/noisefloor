from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field


def _assume_utc(value: datetime | None) -> datetime | None:
    """Проставить UTC времени, пришедшему из БД без часового пояса.

    SQLite зону не хранит: записанное как UTC читается обратно «голым».
    Браузер строку без зоны понимает как МЕСТНОЕ время, поэтому только что
    выполненная синхронизация показывалась как «3 часа назад» на UTC+3.
    Чиним на выходе из API — тогда любой потребитель, не только наш
    интерфейс, получает однозначную метку времени."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


# Время, которое пришло из базы и обязано уехать наружу с зоной.
UtcDatetime = Annotated[datetime, AfterValidator(_assume_utc)]


# --- Auth ---

class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class MeResponse(BaseModel):
    username: str


# --- Server / interface ---

class ServerRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    interface_name: str
    public_key: str
    address: str
    listen_port: int
    dns: str
    mtu: int | None
    effective_mtu: int
    endpoint_host: str
    egress_interface: str
    cascade_enabled: bool
    cascade_vless_url: str
    cascade_last_error: str | None
    split_ru_direct: bool = False
    cascade_sync_url: str = ""
    cascade_sync_token: str = ""
    cascade_sync_error: str | None = None
    cascade_synced_at: UtcDatetime | None = None
    cascade_relay_version: str | None = None
    cascade_all_down: str = "block"
    cascade_direct_sites: str = ""
    cascade_ipv6: str = "off"
    cascade_relay_ipv6: str | None = ""
    host_ipv6: str | None = ""
    ipv6_autofix: bool = True
    jc: int
    jmin: int
    jmax: int
    s1: int
    s2: int
    s3: int
    s4: int
    h1: str
    h2: str
    h3: str
    h4: str
    i1: str
    i2: str
    i3: str
    i4: str
    i5: str
    last_apply_status: str | None
    last_apply_error: str | None
    last_applied_at: UtcDatetime | None
    updated_at: UtcDatetime


class ServerUpdate(BaseModel):
    address: str | None = None
    listen_port: int | None = Field(default=None, ge=1, le=65535)
    dns: str | None = None
    mtu: int | None = None
    endpoint_host: str | None = None
    egress_interface: str | None = None
    cascade_enabled: bool | None = None
    cascade_vless_url: str | None = None
    split_ru_direct: bool | None = None
    cascade_sync_url: str | None = None
    cascade_sync_token: str | None = None
    cascade_all_down: Literal["block", "direct"] | None = None
    cascade_direct_sites: str | None = Field(default=None, max_length=50000)
    cascade_ipv6: Literal["off", "auto", "on"] | None = None
    cascade_relay_ipv6: str | None = Field(default=None, max_length=64)
    host_ipv6: str | None = Field(default=None, max_length=64)
    ipv6_autofix: bool | None = None
    jc: int | None = Field(default=None, ge=0, le=128)
    jmin: int | None = Field(default=None, ge=0)
    jmax: int | None = Field(default=None, ge=0)
    s1: int | None = Field(default=None, ge=12)  # 3.1: >= nonce (12)
    s2: int | None = Field(default=None, ge=12)  # 3.1: >= nonce (12)
    s3: int | None = Field(default=None, ge=12)  # 3.1: >= nonce (12)
    s4: int | None = Field(default=None, ge=12)  # 3.1: >= nonce (12)
    h1: str | None = None
    h2: str | None = None
    h3: str | None = None
    h4: str | None = None
    i1: str | None = None
    i2: str | None = None
    i3: str | None = None
    i4: str | None = None
    i5: str | None = None


class ApplyResult(BaseModel):
    ok: bool
    message: str
    live_management_available: bool


class RelayCreate(BaseModel):
    vless_url: str = ""
    sync_url: str = ""
    sync_token: str = ""
    ipv6: str = Field(default="", max_length=64)


class RelayStatus(BaseModel):
    """Без uuid, ключей и токена: это готовый доступ к релею."""
    id: int
    primary: bool
    host: str | None = None
    port: int | None = None
    sni: str | None = None
    label: str | None = None
    sync_enabled: bool = False
    sync_error: str | None = None
    synced_at: UtcDatetime | None = None
    version: str | None = None
    active: bool = False  # через него сейчас идёт трафик
    ipv6: str | None = None
    via_ipv6: bool = False  # xray и синхронизация идут к нему по IPv6


class Ipv6RelayCheck(BaseModel):
    id: int
    primary: bool
    host: str | None = None
    address: str | None = None
    vless_ok: bool | None = None
    sync_ok: bool | None = None
    ok: bool = False
    latency_ms: float | None = None
    error: str | None = None
    via_ipv6: bool = False


class Ipv6Repair(BaseModel):
    at: UtcDatetime
    ok: bool
    actions: list[str] = []
    error: str | None = None


class Ipv6Status(BaseModel):
    """Связь с релеем по IPv6 и что ей мешает (app/relay_ipv6.py)."""
    mode: str = "off"
    checked_at: UtcDatetime | None = None
    host_addresses: list[str] = []
    default_route: bool = False
    own_address: str | None = None
    own_present: bool | None = None  # None - адрес в настройках не вписан
    autofix: bool = True
    ok: bool = False  # все релеи с IPv6 отвечают по IPv6
    relays: list[Ipv6RelayCheck] = []
    problems: list[str] = []
    repair: Ipv6Repair | None = None
    fix_command: str = ""


class CascadeStatus(BaseModel):
    enabled: bool
    configured: bool  # ссылка указана и разобралась без ошибок
    running: bool  # процесс xray сейчас жив
    error: str | None
    uplink: int = 0
    downlink: int = 0
    # Ниже — итог реальной пробы наружу через каскад. Отличать это от
    # running обязательно: процесс может быть жив, а трафик не идти.
    verified_ok: bool | None = None  # None — проверки ещё не было
    verified_at: UtcDatetime | None = None
    verify_error: str | None = None
    restarts: int = 0  # сколько раз сторож поднимал упавший xray
    relays: list[RelayStatus] = []
    all_down: str = "block"
    # xray не работает, и клиенты сейчас выходят с адреса этого сервера.
    intercept_suspended: bool = False
    # Проба через настоящий туннель. Отдельно от verified_ok: та минует awg0,
    # iptables и MTU. None - контейнер канарейки не запущен или ещё не проверял.
    canary_ok: bool | None = None
    canary_checked_at: UtcDatetime | None = None
    canary_error: str | None = None
    canary_stage: str | None = None  # на чём упала: handshake, dns, exit_ip, download
    # Простое объяснение и шаги самопроверки: {"title", "meaning", "steps": [...]}
    canary_hint: dict | None = None
    canary_exit_ip: str | None = None
    canary_duration_ms: int | None = None
    canary_speed_bps: int | None = None
    # Синхронизация параметров с релеем
    sync_enabled: bool = False
    sync_error: str | None = None
    synced_at: UtcDatetime | None = None
    relay_rotation_at: UtcDatetime | None = None
    # Куда и подо что настроен каскад — без uuid и ключей: панель показывает
    # это администратору, а держать перед глазами готовый доступ к релею
    # незачем, тем более что панель работает без TLS.
    relay_host: str | None = None
    relay_port: int | None = None
    relay_sni: str | None = None
    relay_label: str | None = None
    # Как трафик клиентов заворачивается в каскад. В режиме redirect UDP
    # (звонки Telegram/WhatsApp, QUIC, DNS) уходит мимо каскада с адресом
    # этого сервера — панель показывает это предупреждением.
    intercept_mode: Literal["tproxy", "redirect"] = "tproxy"
    intercept_mode_setting: str = "auto"  # что стоит в CASCADE_INTERCEPT_MODE
    kernel: str = ""
    kernel_supports_tproxy: bool = True


# --- Дополнительные протоколы (AWG 2.0, AWG 1.x, обычный WireGuard) ---

Protocol = Literal["awg2", "awg20", "awg1", "wg"]


class TunnelRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    protocol: Protocol
    interface_name: str
    enabled: bool
    public_key: str
    address: str
    listen_port: int
    jc: int
    jmin: int
    jmax: int
    s1: int
    s2: int
    s3: int = 0
    s4: int = 0
    h1: str
    h2: str
    h3: str
    h4: str
    last_apply_status: str | None
    last_apply_error: str | None
    last_applied_at: UtcDatetime | None
    # живое состояние, в БД не хранится
    interface_up: bool = False
    peers_total: int = 0


class TunnelUpdate(BaseModel):
    enabled: bool | None = None
    address: str | None = None
    listen_port: int | None = Field(default=None, ge=1, le=65535)
    jc: int | None = Field(default=None, ge=0, le=128)
    jmin: int | None = Field(default=None, ge=0, le=1280)
    jmax: int | None = Field(default=None, ge=0, le=1280)
    s1: int | None = Field(default=None, ge=0, le=1132)
    s2: int | None = Field(default=None, ge=0, le=1188)
    s3: int | None = Field(default=None, ge=0, le=1188)
    s4: int | None = Field(default=None, ge=0, le=1188)
    h1: str | None = None
    h2: str | None = None
    h3: str | None = None
    h4: str | None = None


# --- Peers ---

class PeerCreate(BaseModel):
    # Без \r\n: имя пира попадает в awg0.conf как комментарий
    # "# {peer.name}" — перевод строки в значении дал бы возможность
    # вставить в конфиг произвольную "строку" (директиву).
    name: str = Field(min_length=1, max_length=128, pattern=r"^[^\r\n]+$")
    allowed_ips_client: str = "0.0.0.0/0, ::/0"
    dns_override: str | None = None
    persistent_keepalive: int = Field(default=25, ge=0, le=3600)
    note: str | None = None
    # awg2 — основной интерфейс (3.1); awg20, awg1 и wg — дополнительные, их нужно
    # сначала включить на вкладке «Сервер».
    protocol: Protocol = "awg2"


class PeerUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128, pattern=r"^[^\r\n]+$")
    enabled: bool | None = None
    allowed_ips_client: str | None = None
    dns_override: str | None = None
    persistent_keepalive: int | None = Field(default=None, ge=0, le=3600)
    note: str | None = None


class PeerRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    public_key: str
    address: str
    allowed_ips_client: str
    dns_override: str | None
    persistent_keepalive: int
    enabled: bool
    note: str | None
    protocol: Protocol = "awg2"
    created_at: UtcDatetime

    # живой статус (заполняется отдельно, не хранится в БД)
    online: bool = False
    latest_handshake: UtcDatetime | None = None
    transfer_rx: int = 0
    transfer_tx: int = 0


class PeerWithConfig(PeerRead):
    config_text: str


# --- Status ---

class LivePeerStatus(BaseModel):
    peer_id: int
    name: str
    online: bool
    endpoint: str | None
    latest_handshake: UtcDatetime | None
    transfer_rx: int
    transfer_tx: int


class TunnelLiveStatus(BaseModel):
    protocol: Protocol
    interface_name: str
    enabled: bool
    interface_up: bool
    listen_port: int


class StatusResponse(BaseModel):
    live_management_available: bool
    interface_name: str
    interface_up: bool
    interface_mtu: int | None
    listen_port: int | None
    peers: list[LivePeerStatus]
    tunnels: list[TunnelLiveStatus] = []
    # None: правила ещё не проверялись или их здесь быть не должно.
    rules_ok: bool | None = None
    rules_error: str | None = None


class TrafficHistoryPoint(BaseModel):
    t: str
    iface_rx: int
    iface_tx: int
    cascade_enabled: bool
    cascade_running: bool
    cascade_uplink: int
    cascade_downlink: int


# --- Резервные копии ---

class FallbackClientRead(BaseModel):
    id: int
    name: str
    enabled: bool
    link: str
    created_at: UtcDatetime | None = None


class FallbackClientCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128, pattern=r"^[^\r\n]+$")


class FallbackClientUpdate(BaseModel):
    enabled: bool


class FallbackRead(BaseModel):
    enabled: bool
    port: int
    sni: str
    dest: str
    # Где работает вход: "cascade" - в xray каскада, трафик через релей;
    # "direct" - в своём xray, выход с этого сервера.
    mode: str
    # Порт в ссылках клиентов: за nginx (VLESS_BEHIND_PROXY) это 443, а не port.
    public_port: int | None = None
    behind_proxy: bool = False
    # Текст, если порт сменился без участия админа (443 был занят).
    notice: str | None = None
    cascade_running: bool
    listening: bool
    warning: str | None
    clients: list[FallbackClientRead]


class FallbackUpdate(BaseModel):
    enabled: bool
    port: int = Field(ge=1, le=65535)
    sni: str = Field(min_length=1, max_length=253)
    dest: str = Field(min_length=1, max_length=260)


class NotifyVariable(BaseModel):
    name: str
    title: str
    example: str


class NotifyEvent(BaseModel):
    key: str
    group: str
    title: str
    when: str
    default: str
    text: str
    enabled: bool
    variables: list[NotifyVariable]


class NotifySettings(BaseModel):
    webhook_url: str
    telegram_chat_id: str
    telegram_token_set: bool
    queued: int
    last_sent_at: str | None
    last_error: str | None
    events: list[NotifyEvent]


class NotifyUpdate(BaseModel):
    webhook_url: str = Field(default="", max_length=2000)
    telegram_chat_id: str = Field(default="", max_length=64)
    # None - оставить сохранённый токен, пустая строка - удалить.
    telegram_token: str | None = Field(default=None, max_length=200)
    # None - не менять. Пустой текст или равный стандартному - вернуть стандартный.
    templates: dict[str, str] | None = None
    disabled: list[str] | None = None


class BackupStatus(BaseModel):
    last_success_at: str | None
    last_error: str | None


class BackupInfo(BaseModel):
    name: str
    size: int
    created_at: UtcDatetime
    encrypted: bool


# --- Обновление бинарников AmneziaWG ---

class UpdateComponent(BaseModel):
    name: str
    current: str | None
    latest: str | None
    update_available: bool


class UpdateCheckResponse(BaseModel):
    checked_ok: bool
    error: str | None
    update_available: bool
    components: list[UpdateComponent]


class UpdateApplyResponse(BaseModel):
    ok: bool
    output: str


class SelfUpdateApply(BaseModel):
    ok: bool
    message: str
