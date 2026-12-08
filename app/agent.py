#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ТСПУ-монитор — агент (точка проверки в другой сети).

Проверяет те же ресурсы тем же движком, что и сервер (DNS → TCP → TLS → загрузка, разбор по шагам),
и отправляет результаты на сервер. Сам подключается к серверу — в сети агента не нужно открывать порты.
Сервер не может дать агенту никаких команд, кроме списка адресов для проверки.

Запуск:
  python agent.py --server http://адрес-сервера:8181 --token ta_...
  (или переменные окружения SERVER_URL и AGENT_TOKEN — так работает Docker)

Windows (tspu-agent.exe):
  tspu-agent.exe --server http://адрес:8181 --token ta_... --save   запомнить настройки в tspu-agent.json
  tspu-agent.exe --install       запускать при старте Windows (задача планировщика от имени SYSTEM)
  tspu-agent.exe --uninstall     убрать из автозапуска
  tspu-agent.exe --once          одна проверка с выводом результатов — для проверки установки
"""
import argparse
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import server as S


def _fix_console():
    """Русский текст не должен ронять программу: при выводе в файл или конвейер Windows подставляет
    кодировку вроде cp1252, в которой кириллицы нет. Пишем в UTF-8, в консоли — заменяем непечатаемое."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream is None:
                continue
            if stream.isatty():
                stream.reconfigure(errors="replace")
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


_fix_console()

CONF_NAME = "tspu-agent.json"
LOG_NAME = "tspu-agent.log"
TASK_NAME = "TSPU monitor agent"
GOOD = S.GOOD


def base_dir():
    """Папка рядом с программой: там лежат настройки и журнал."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


_to_file = getattr(sys, "frozen", False) or bool(os.environ.get("AGENT_LOG"))


def log(*a):
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + " ".join(str(x) for x in a)
    try:
        if sys.stdout:
            print(line, flush=True)
    except Exception:
        pass
    if _to_file:
        try:
            p = os.path.join(base_dir(), LOG_NAME)
            if os.path.exists(p) and os.path.getsize(p) > 1_000_000:
                os.replace(p, p + ".1")
            with open(p, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass


S.log = log   # сообщения движка проверок — в тот же журнал


def load_conf():
    try:
        with open(os.path.join(base_dir(), CONF_NAME), encoding="utf-8") as f:
            d = json.load(f)
            return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save_conf(d):
    p = os.path.join(base_dir(), CONF_NAME)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=2)
    log("настройки сохранены:", p)


def norm_server(url):
    url = (url or "").strip().rstrip("/")
    if url and "://" not in url:
        url = "http://" + url
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return None
    return url


class Link:
    """Связь с сервером: POST /api/agent/sync с ключом агента."""

    def __init__(self, server, token, ca=None):
        self.url = server + "/api/agent/sync"
        self.token = token
        self.ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
        self.last = 0.0

    def sync(self, results):
        wait = self.last + S.AGENT_MIN_SYNC + 0.2 - time.time()   # сервер принимает не чаще раза в 2 с
        if wait > 0:
            time.sleep(wait)
        self.last = time.time()
        body = json.dumps({"version": S.VERSION, "results": results}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(self.url, data=body, method="POST", headers={
            "Content-Type": "application/json", "X-Agent-Token": self.token,
            "User-Agent": f"tspu-agent/{S.VERSION}"})
        with urllib.request.urlopen(req, timeout=30, context=self.ctx) as r:
            return json.load(r)


def build_targets(cfg):
    out = []
    for x in cfg.get("targets") or []:
        if not isinstance(x, dict):
            continue
        p = S.parse_url(x.get("url"))
        if p and isinstance(x.get("id"), str):
            out.append(dict(p, id=x["id"], group=x.get("group") or "user"))
    return out


def run_cycle(pool, cfg, neutral):
    """Одна проверка всех ресурсов. Возвращает (результаты для сервера, новые посторонние серверы для SNI)."""
    targets = build_targets(cfg)
    timeout = _num(cfg.get("timeout"), 2, 30, 7)
    opts = dict(cfg.get("opts") or {}, neutral=neutral)
    res = list(pool.map(lambda t: (t, S.check_full(t, timeout, opts)), targets))
    results = []
    new_neutral = []
    for t, r in res:
        item = dict(id=t["id"], status=r["status"], detail=r.get("detail") or "", ms=r.get("ms"))
        if r.get("layers") is not None:
            item["layers"] = r["layers"]
        results.append(item)
        if t["group"] != "user" and r["status"] in GOOD and r.get("ip"):
            new_neutral.append((r["ip"], t["group"]))
    new_neutral.sort(key=lambda x: x[1] != "foreign")
    return results, new_neutral[:6], targets


def _num(v, lo, hi, default):
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


def _why(e):
    """Понятное объяснение ошибки связи с сервером."""
    if isinstance(e, ssl.SSLCertVerificationError):
        return (f"сертификат монитора не прошёл проверку ({e.verify_message}). Если у монитора свой сертификат, "
                "укажите файл УЦ: --ca файл (в Docker — AGENT_CA)")
    if isinstance(e, urllib.error.URLError) and isinstance(e.reason, ssl.SSLCertVerificationError):
        return _why(e.reason)
    if isinstance(e, ValueError):
        return "сервер ответил не так, как ТСПУ-монитор: проверьте адрес (SERVER_URL)"
    return f"нет связи с сервером ({e})"


def run(link, once=False):
    """Цикл агента: проверить → сразу отправить результаты и получить список на следующий раз → подождать.
    Результаты уходят сразу после проверки, а не через интервал — иначе сбой у агента опаздывал бы."""
    pool = ThreadPoolExecutor(max_workers=16)
    cfg, neutral, backoff, name, pending, targets = None, [], 5, None, [], []
    while True:
        t0 = time.time()
        if cfg is not None:
            try:
                if cfg.get("paused"):
                    pending = []
                else:
                    pending, neutral, targets = run_cycle(pool, cfg, neutral)
            except Exception as e:                        # одна неудачная проверка не должна останавливать агента
                log("ошибка при проверке:", e)
                pending = []
            if once:
                for t, r in zip(targets, pending):
                    mark = "OK " if r["status"] in GOOD else "!! "
                    print(f"{mark}{t['host']:<40} {S.LABELS.get(r['status'], r['status'])}"
                          + (f" · {r['ms']} мс" if r.get("ms") is not None else "") + (f" · {r['detail']}" if r["detail"] else ""))
        try:
            new = link.sync(pending)
            pending = []
            backoff = 5
        except urllib.error.HTTPError as e:
            if e.code == 401:
                log("сервер не принял ключ агента — проверьте ключ или выдайте новый в настройках монитора")
                if once:
                    return 2
                cfg = None
                time.sleep(60)
            elif e.code == 429:
                time.sleep(3)
            else:
                log(f"сервер ответил ошибкой {e.code}, повтор через {backoff} с")
                time.sleep(backoff)
                backoff = min(60, backoff * 2)
            continue
        except Exception as e:
            log(_why(e) + (f", повтор через {backoff} с" if not once else ""))
            if once:
                return 3
            time.sleep(backoff)
            backoff = min(60, backoff * 2)
            continue
        if not isinstance(new, dict) or not new.get("ok"):
            log("сервер ответил не так, как ТСПУ-монитор: проверьте адрес (SERVER_URL)")
            if once:
                return 3
            time.sleep(30)
            continue
        if once and cfg is not None:
            print("Результаты отправлены на сервер.")
            return 0
        first = cfg is None
        cfg = new
        if name != (cfg.get("agent") or {}).get("name"):
            name = (cfg.get("agent") or {}).get("name") or "?"
            log(f"подключён к серверу как «{name}», ресурсов для проверки: {len(cfg.get('targets') or [])}")
        if cfg.get("paused") and first:
            log("монитор на паузе — агент ждёт")
        if first:
            continue                                     # список получен — сразу первая проверка
        interval = _num(cfg.get("interval"), 5, 3600, 30)
        time.sleep(max(0.0, t0 + interval - time.time()))


# ---------------------------------------------------------------- автозапуск в Windows
def _self_cmd():
    if getattr(sys, "frozen", False):
        return f'"{os.path.abspath(sys.executable)}"'
    return f'"{sys.executable}" "{os.path.abspath(__file__)}"'


def install():
    if os.name != "nt":
        print("--install работает только в Windows. В Linux запускайте агента в Docker: docker-compose.agent.yml")
        return 1
    cmd = ["schtasks", "/Create", "/F", "/SC", "ONSTART", "/RU", "SYSTEM", "/RL", "HIGHEST",
           "/TN", TASK_NAME, "/TR", _self_cmd()]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print("Не удалось создать задачу (запустите от имени администратора):", (r.stderr or r.stdout).strip())
        return 1
    subprocess.run(["schtasks", "/Run", "/TN", TASK_NAME], capture_output=True)
    print(f"Готово: агент запущен и будет стартовать вместе с Windows. Журнал: {os.path.join(base_dir(), LOG_NAME)}")
    return 0


def uninstall():
    if os.name != "nt":
        print("--uninstall работает только в Windows")
        return 1
    subprocess.run(["schtasks", "/End", "/TN", TASK_NAME], capture_output=True)
    r = subprocess.run(["schtasks", "/Delete", "/F", "/TN", TASK_NAME], capture_output=True, text=True)
    print("Агент убран из автозапуска." if r.returncode == 0 else "Задача не найдена или нет прав администратора.")
    return 0 if r.returncode == 0 else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="Агент ТСПУ-монитора: проверяет ресурсы из своей сети и отправляет результаты на сервер.")
    ap.add_argument("--server", help="адрес монитора, например http://192.0.2.10:8181")
    ap.add_argument("--token", help="ключ агента из настроек монитора")
    ap.add_argument("--ca", help="файл сертификата УЦ, если у монитора свой сертификат HTTPS")
    ap.add_argument("--save", action="store_true", help=f"запомнить адрес и ключ в {CONF_NAME} рядом с программой")
    ap.add_argument("--install", action="store_true", help="Windows: запускать при старте системы")
    ap.add_argument("--uninstall", action="store_true", help="Windows: убрать из автозапуска")
    ap.add_argument("--once", action="store_true", help="одна проверка с выводом результатов")
    a = ap.parse_args(argv)

    if a.uninstall:
        return uninstall()
    conf = load_conf()
    server = norm_server(a.server or os.environ.get("SERVER_URL") or conf.get("server"))
    token = (a.token or os.environ.get("AGENT_TOKEN") or conf.get("token") or "").strip()
    ca = a.ca or os.environ.get("AGENT_CA") or conf.get("ca") or None
    if a.save or (a.install and (a.server or a.token)):
        if not server or not token:
            print("Для сохранения нужны и --server, и --token")
            return 1
        save_conf(dict(server=server, token=token, **({"ca": ca} if ca else {})))
    if a.install:
        if not server or not token:
            print(f"Сначала укажите адрес и ключ: --server ... --token ... (они сохранятся в {CONF_NAME})")
            return 1
        return install()
    if not server or not token:
        ap.print_help()
        print("\nНужны адрес сервера и ключ агента: --server и --token (или SERVER_URL и AGENT_TOKEN).")
        return 1
    log(f"агент ТСПУ-монитора v{S.VERSION}: сервер {server}")
    try:
        return run(Link(server, token, ca), once=a.once)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
