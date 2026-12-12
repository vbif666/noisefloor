"""
Свои исключения из каскада: сайты, которые идут напрямую с этого сервера.

Администратор вписывает по строке на сайт, как ему удобнее: ссылкой
(https://huggingface.co/models), именем (huggingface.co, *.hf.co) или
адресом (203.0.113.7, 198.51.100.0/24). Панель хранит уже разобранный
список: имя без схемы, пути и порта, в нижнем регистре и в punycode, или
адрес/подсеть. Разбор при сохранении, а не при сборке конфига: опечатка
должна вернуться ошибкой сразу, а не молча выпасть из маршрутизации.

Имя совпадает вместе со всеми поддоменами (в xray это domain:X): у сайтов
статика и загрузки почти всегда на поддоменах, и перечислять их вручную
никто не станет. Имя берётся из SNI/Host, который разбирает вход каскада,
или из запроса клиента VLESS. Адрес нужен для того, что приходит без имени:
приложения с IP в коде, звонки.

Правила стоят выше разделения по geoip и выше выученных исключений: явное
решение администратора важнее любой эвристики.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

DOMAIN_RULE_TAG = "nf-direct-domain"
IP_RULE_TAG = "nf-direct-ip"

MAX_ENTRIES = 500

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class DirectSiteError(ValueError):
    pass


def _ip_entry(value: str) -> str | None:
    try:
        if "/" in value:
            return str(ipaddress.ip_network(value, strict=False))
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _domain_entry(value: str) -> str | None:
    host = value.rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    elif host.startswith("."):
        host = host[1:]
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    labels = host.split(".")
    if len(labels) < 2 or len(host) > 253 or not all(_LABEL.match(label) for label in labels):
        return None
    # Домен верхнего уровня из одних цифр - это недописанный адрес, а не имя.
    if labels[-1].isdigit():
        return None
    return host


def normalize_entry(raw: str) -> str:
    """Одна строка ввода -> имя или адрес/подсеть. DirectSiteError, если не разобрать."""
    value = raw.strip()
    if "://" in value:
        parts = urlsplit(value)
        host = parts.hostname or ""
    else:
        ip = _ip_entry(value)
        if ip:
            return ip
        # huggingface.co/models, huggingface.co:443
        host = value.split("/", 1)[0]
        if host.count(":") == 1:
            host = host.split(":", 1)[0]
    host = host.strip("[]")
    entry = _ip_entry(host) or _domain_entry(host)
    if not entry:
        raise DirectSiteError(f"не похоже на сайт или адрес: {raw.strip()!r}")
    return entry


def parse(text: str | None) -> list[str]:
    """Весь список из поля ввода. Пустые строки и комментарии (#) пропускаются,
    повторы схлопываются, порядок сохраняется."""
    entries: list[str] = []
    seen: set[str] = set()
    for line in (text or "").replace(",", "\n").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        entry = normalize_entry(line)
        if entry not in seen:
            seen.add(entry)
            entries.append(entry)
    if len(entries) > MAX_ENTRIES:
        raise DirectSiteError(f"слишком много исключений: {len(entries)}, предел {MAX_ENTRIES}")
    return entries


def normalize_text(text: str | None) -> str:
    return "\n".join(parse(text))


def split(entries: list[str]) -> tuple[list[str], list[str]]:
    """(имена, адреса)"""
    domains, ips = [], []
    for entry in entries:
        (ips if _ip_entry(entry) else domains).append(entry)
    return domains, ips


def rules(entries: list[str], inbounds: list[str], tag_suffix: str = "") -> list[dict]:
    """Правила xray для указанных входов; outbound - прямой выход сервера."""
    domains, ips = split(entries)
    tagged = {"type": "field", "inboundTag": list(inbounds), "outboundTag": "direct"}
    out = []
    if domains:
        out.append({"ruleTag": DOMAIN_RULE_TAG + tag_suffix, **tagged,
                    "domain": [f"domain:{d}" for d in domains]})
    if ips:
        out.append({"ruleTag": IP_RULE_TAG + tag_suffix, **tagged, "ip": ips})
    return out
