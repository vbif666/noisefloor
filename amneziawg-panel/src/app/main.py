import threading
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import awg_supervisor, backup, bootstrap, canary, cascade, cascade_sync, config_sync, notify, relay_ipv6, relays, self_update, traffic_history, vless_server
from .config import settings
from .database import Base, SessionLocal, engine, run_migrations
from .models import ServerConfig, Tunnel
from .routers import auth, backup as backup_router, fallback as fallback_router, notify as notify_router, peers, server, status, tunnels, updates

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


class RevalidatingStaticFiles(StaticFiles):
    """Статика с обязательной перепроверкой у сервера.

    Без Cache-Control браузер кэширует файлы по своему усмотрению, и после
    docker compose pull человек продолжает видеть СТАРЫЙ интерфейс: контейнер
    обновился, а app.js в браузере остался прежний. Выглядит это как «обновление
    не доехало» и заставляет искать поломку там, где её нет.

    no-cache не запрещает хранить копию — он требует спросить сервер, не
    изменился ли файл. ETag уже отдаётся, поэтому неизменившийся файл стоит
    один ответ 304 без тела."""

    def file_response(self, *args, **kwargs):
        response = super().file_response(*args, **kwargs)
        response.headers["Cache-Control"] = "no-cache"
        return response

_traffic_history_stop = threading.Event()
_cascade_supervisor_stop = threading.Event()
_awg_supervisor_stop = threading.Event()
_canary_stop = threading.Event()
_backup_stop = threading.Event()
_cascade_sync_stop = threading.Event()
_relay_ipv6_stop = threading.Event()
_notify_stop = threading.Event()
_self_update_stop = threading.Event()


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    run_migrations()
    db = SessionLocal()
    try:
        bootstrap.run(db)
        # Перенос релея из server_config в список. После отката на старую
        # версию и обратно столбцы могли измениться: тут они и подхватываются.
        relays.pull_primary(db, config_sync.get_server(db))
        if settings.auto_apply_on_start:
            # Docker-шаблон: поднимаем awg0 сразу при старте, без ручного
            # клика "Apply" в UI. best-effort — если утилит awg нет в PATH
            # или live_management выключен, apply() сама вернёт ok=False,
            # панель всё равно останется рабочей как генератор конфигов.
            result = config_sync.apply_current_config(db)
            print(f"[startup] auto-apply awg0: ok={result.ok} {result.output}")
        # Первая отметка здоровья сразу, чтобы /api/health не ждал 30 секунд
        # до первого прохода надзора.
        awg_supervisor.check(db.query(ServerConfig).first(), db.query(Tunnel).all())
    finally:
        db.close()
    threading.Thread(target=traffic_history.run, args=(_traffic_history_stop,), daemon=True).start()
    # Надзор за каскадом: регулярно проверяет реальной пробой, что через каскад
    # вообще идёт трафик.
    threading.Thread(target=cascade.supervise, args=(_cascade_supervisor_stop,), daemon=True).start()
    # Сторож процесса xray: упавший поднимается за секунды, а не к следующей
    # проверке.
    threading.Thread(target=cascade.watch, args=(_cascade_supervisor_stop,), daemon=True).start()
    # Сторож отдельного xray для VLESS без каскада.
    threading.Thread(target=vless_server.watch, args=(_cascade_supervisor_stop,), daemon=True).start()
    # Надзор за самим туннелем: если amneziawg-go убит (OOM, 2026-09-20) и
    # awg0 исчез — поднимает его заново. Без этого панель жива, VPN мёртв,
    # и HEALTHCHECK этого не видит.
    threading.Thread(target=awg_supervisor.supervise, args=(_awg_supervisor_stop,), daemon=True).start()
    # Канарейка: служебный пир и настройки для контейнера с пробой через туннель.
    threading.Thread(target=canary.run, args=(_canary_stop,), daemon=True).start()
    # Резервные копии: одна сразу при старте, дальше раз в сутки. В data
    # лежат ключи всех клиентов — без копий их потеря невосстановима.
    threading.Thread(target=backup.run, args=(_backup_stop,), daemon=True).start()
    # Синхронизация с релеем: подтягивает его SNI и camouflage dest, чтобы
    # их не приходилось держать одинаковыми на двух серверах руками.
    threading.Thread(target=cascade_sync.run, args=(_cascade_sync_stop,), daemon=True).start()
    # Связь с релеем по IPv6: проверка раз в минуту, починка адреса и
    # переключение xray между IPv6 и IPv4 в режиме auto.
    threading.Thread(target=relay_ipv6.run, args=(_relay_ipv6_stop,), daemon=True).start()
    # Проверка собственных обновлений: раз в шесть часов спрашивает, не
    # вышла ли новая версия, и показывает это в панели. Само обновление
    # делает хостовый агент по запросу администратора.
    threading.Thread(target=self_update.run, args=(_self_update_stop,), daemon=True).start()
    # Уведомления о смене состояний. Без настроенного канала только помнит их.
    threading.Thread(target=notify.run, args=(_notify_stop,), daemon=True).start()
    try:
        yield
    finally:
        _traffic_history_stop.set()
        _cascade_supervisor_stop.set()
        _awg_supervisor_stop.set()
        _canary_stop.set()
        _backup_stop.set()
        _cascade_sync_stop.set()
        _relay_ipv6_stop.set()
        _self_update_stop.set()
        _notify_stop.set()


app = FastAPI(title="AmneziaWG Panel", version="1.0.0", lifespan=lifespan)



@app.get("/api/health")
def api_health():
    """Здоровье без пароля — для HEALTHCHECK и хостового агента обновлений.
    503, если туннель должен быть поднят, а его нет. Ничего секретного."""
    data = awg_supervisor.health()
    data["version"] = self_update.current_build().version
    return JSONResponse(data, status_code=200 if data["ok"] else 503)


app.include_router(auth.router, prefix="/api/auth", tags=["auth"])
app.include_router(server.router, prefix="/api/server", tags=["server"])
app.include_router(peers.router, prefix="/api/peers", tags=["peers"])
app.include_router(tunnels.router, prefix="/api/tunnels", tags=["tunnels"])
app.include_router(status.router, prefix="/api/status", tags=["status"])
app.include_router(updates.router, prefix="/api/updates", tags=["updates"])
app.include_router(backup_router.router, prefix="/api/backup", tags=["backup"])
app.include_router(notify_router.router, prefix="/api/notify", tags=["notify"])
app.include_router(fallback_router.router, prefix="/api/fallback", tags=["fallback"])

if STATIC_DIR.exists():
    app.mount("/", RevalidatingStaticFiles(directory=str(STATIC_DIR), html=True), name="static")
