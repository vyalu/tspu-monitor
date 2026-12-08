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

Адреса локальной сети (10.x, 192.168.x и т. п.) агент не проверяет, пока это не разрешено ключом --private
(или AGENT_PRIVATE=1) — так агент на чужом сервере (VPS) не станет стучаться во внутреннюю сеть хостера,
даже если монитор попросит. Пока монитор недоступен, агент продолжает проверки и копит результаты
(до суток) — когда связь вернётся, они уйдут в историю.
"""
import argparse
import errno
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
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
BACKLOG_MAX = 30000          # проверок без связи с монитором — не больше
BACKLOG_AGE = 86400          # и не старше суток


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
        self.lock = threading.Lock()      # основной цикл и частая проверка шлют по очереди
        self.cfg = None                   # последний список от сервера — общий для обоих циклов
        self.bl, self.bl_seq, self.bl_lock = [], 0, threading.Lock()   # результаты, не дошедшие до монитора
        self.down_since = None
        self.down_logged = 0.0

    def stash(self, results):
        """Монитор недоступен — результаты откладываем, чтобы дослать потом (в историю)."""
        now = time.time()
        with self.bl_lock:
            for r in results:
                x = dict(id=r["id"], t=r.get("t") or int(now * 1000), status=r["status"], ms=r.get("ms"))
                if r["status"] not in GOOD and r.get("detail"):
                    x["detail"] = r["detail"][:150]
                self.bl_seq += 1
                self.bl.append((self.bl_seq, x))
            self._trim(now)

    def _trim(self, now):
        cut, drop = int((now - BACKLOG_AGE) * 1000), 0
        while drop < len(self.bl) and (len(self.bl) - drop > BACKLOG_MAX or self.bl[drop][1]["t"] < cut):
            drop += 1
        del self.bl[:drop]

    def backlog_left(self):
        with self.bl_lock:
            return len(self.bl)

    def offline(self, results, why):
        self.stash(results)
        now = time.time()
        if self.cfg is None:
            log(why)
        elif self.down_since is None:
            self.down_since = self.down_logged = now
            log(why + " — проверки продолжаются, результаты будут досланы, когда связь вернётся")
        elif now - self.down_logged >= 600:
            self.down_logged = now
            log(f"всё ещё нет связи с сервером ({int((now - self.down_since) // 60)} мин), "
                f"накоплено проверок: {len(self.bl)} — {why}")

    def sync(self, results):
        with self.lock:
            wait = self.last + S.AGENT_MIN_SYNC + 0.2 - time.time()   # сервер принимает не чаще раза в 2 с
            if wait > 0:
                time.sleep(wait)
            self.last = time.time()
            with self.bl_lock:
                self._trim(time.time())
                chunk = self.bl[:S.AGENT_MAX_BACKLOG]
                total = len(self.bl)
            while True:
                d = {"version": S.VERSION, "results": results}
                if chunk:
                    d["backlog"] = [x for _, x in chunk]
                    d["backlog_left"] = total - len(chunk)
                body = json.dumps(d, ensure_ascii=False).encode("utf-8")
                if len(body) <= S.MAX_BODY - 4096 or not chunk:
                    break
                chunk = chunk[:len(chunk) // 2]
            req = urllib.request.Request(self.url, data=body, method="POST", headers={
                "Content-Type": "application/json", "X-Agent-Token": self.token,
                "User-Agent": f"tspu-agent/{S.VERSION}"})
            with urllib.request.urlopen(req, timeout=30, context=self.ctx) as r:
                new = json.load(r)
            if isinstance(new, dict) and new.get("ok"):
                self.cfg = new
                with self.bl_lock:
                    if chunk:
                        self.bl = [e for e in self.bl if e[0] > chunk[-1][0]]
                    left = len(self.bl)
                if self.down_since is not None:
                    log(f"связь с сервером восстановлена (не было {max(1, int((time.time() - self.down_since) // 60))} мин)"
                        + (f", досылаю накопленные проверки: {left + len(chunk)}" if chunk else ""))
                    self.down_since = None
            return new


_guard = threading.local()
_skipped = set()


def install_guard(server_url):
    """Агент не соединяется с адресами локальной сети (кроме самого монитора), пока не разрешено --private.
    Проверяется каждое соединение, а не только адрес ресурса: перенаправление или подменённый DNS
    тоже не уведут агента во внутреннюю сеть."""
    allow = set()                             # только сам монитор: его адрес и порт
    u = urllib.parse.urlsplit(server_url)
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        allow.update((x[4][0], port) for x in socket.getaddrinfo(u.hostname, port))
    except OSError:
        pass

    def denied(addr):
        if not isinstance(addr, tuple) or not addr or not isinstance(addr[0], str):
            return False
        try:
            ipaddress.ip_address(addr[0])
        except ValueError:
            return False
        return (addr[0], addr[1] if len(addr) > 1 else None) not in allow and S.is_private(addr[0])

    base = socket.socket

    class Guarded(base):
        def connect(self, addr):
            if denied(addr):
                _guard.hit = True
                raise OSError(errno.EACCES, "агенту не разрешены адреса локальной сети")
            return super().connect(addr)

        def connect_ex(self, addr):
            if denied(addr):
                _guard.hit = True
                return errno.EACCES
            return super().connect_ex(addr)

        def sendto(self, data, *args):
            if args and denied(args[-1]):
                _guard.hit = True
                raise OSError(errno.EACCES, "агенту не разрешены адреса локальной сети")
            return super().sendto(data, *args)

    socket.socket = Guarded


def checked(t, timeout, opts):
    """Проверка ресурса; None — если она упёрлась в адрес локальной сети (такой результат не отправляем)."""
    _guard.hit = False
    r = S.check_full(t, timeout, opts)
    if getattr(_guard, "hit", False):
        if t["host"] not in _skipped:
            _skipped.add(t["host"])
            log(f"пропускаю {t['host']}: это адрес локальной сети. Если агент стоит в вашей сети (филиал через VPN), "
                "разрешите такие адреса: --private или AGENT_PRIVATE=1")
        return None
    return r


def build_targets(cfg):
    out = []
    for x in cfg.get("targets") or []:
        if not isinstance(x, dict):
            continue
        p = S.parse_url(x.get("url"))
        if p and isinstance(x.get("id"), str):
            every = x.get("every")
            every = every if isinstance(every, int) and 5 <= every <= 60 else None
            out.append(dict(p, id=x["id"], group=x.get("group") or "user", every=every))
    return out


def _item(t, r):
    item = dict(id=t["id"], status=r["status"], detail=r.get("detail") or "", ms=r.get("ms"), t=int(time.time() * 1000))
    if r.get("layers") is not None:
        item["layers"] = r["layers"]
    return item


def run_cycle(pool, cfg, neutral, include_fast=False):
    """Одна проверка всех ресурсов, кроме тех, что на частой проверке (у них свой цикл).
    Возвращает (результаты для сервера, новые посторонние серверы для SNI, проверенные ресурсы)."""
    targets = [t for t in build_targets(cfg) if include_fast or not t["every"]]
    timeout = _num(cfg.get("timeout"), 2, 30, 7)
    opts = dict(cfg.get("opts") or {}, neutral=neutral)
    res = list(pool.map(lambda t: (t, checked(t, timeout, opts)), targets))
    results = []
    new_neutral = []
    for t, r in res:
        if r is None:
            continue
        results.append(_item(t, r))
        if t["group"] != "user" and r["status"] in GOOD and r.get("ip"):
            new_neutral.append((r["ip"], t["group"]))
    new_neutral.sort(key=lambda x: x[1] != "foreign")
    return results, new_neutral[:6], [t for t, r in res if r is not None]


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


def fast_loop(link, neutral_ref):
    """Частая проверка: ресурсы, которым сервер задал интервал (every), проверяются по своему расписанию.
    Зависший замер не задерживает остальные; результаты уходят пачкой не чаще раза в 2 секунды."""
    pool = ThreadPoolExecutor(max_workers=10)
    nxt, inflight, queue, ql = {}, set(), [], threading.Lock()
    last_flush = 0.0

    def job(t, timeout, opts):
        try:
            r = checked(t, timeout, opts)
            if r is not None:
                with ql:
                    queue.append(_item(t, r))
        except Exception as e:
            log("ошибка частой проверки:", t["host"], e)
        finally:
            with ql:
                inflight.discard(t["id"])
    while True:
        time.sleep(1)
        try:
            cfg = link.cfg
            if not cfg or cfg.get("paused"):
                continue
            fast = [t for t in build_targets(cfg) if t["every"]]
            timeout = _num(cfg.get("timeout"), 2, 30, 7)
            opts = dict(cfg.get("opts") or {}, neutral=neutral_ref[0])
            now = time.time()
            for t in fast:
                with ql:
                    if t["id"] in inflight or now < nxt.get(t["id"], 0):
                        continue
                    inflight.add(t["id"])
                nxt[t["id"]] = now + t["every"]
                pool.submit(job, t, timeout, opts)
            with ql:
                batch = queue[:] if queue and now - last_flush >= S.AGENT_MIN_SYNC + 0.2 else []
                del queue[:len(batch)]
            if batch:
                last_flush = now
                try:
                    link.sync(batch)
                except urllib.error.HTTPError as e:
                    if e.code != 401:
                        link.offline(batch, f"частая проверка: сервер ответил ошибкой {e.code}")
                except Exception as e:
                    link.offline(batch, "частая проверка: " + _why(e))
        except Exception as e:
            log("ошибка цикла частой проверки:", e)


def run(link, once=False):
    """Цикл агента: проверить → сразу отправить результаты и получить список на следующий раз → подождать.
    Результаты уходят сразу после проверки, а не через интервал — иначе сбой у агента опаздывал бы.
    Если монитор недоступен, проверки идут по прежнему расписанию, а результаты копятся до связи."""
    pool = ThreadPoolExecutor(max_workers=16)
    cfg, neutral, backoff, name, targets = None, [], 5, None, []
    neutral_ref = [neutral]
    if not once:
        threading.Thread(target=fast_loop, args=(link, neutral_ref), daemon=True).start()
    while True:
        t0 = time.time()
        pending = []
        if cfg is not None and not cfg.get("paused"):
            try:
                pending, neutral, targets = run_cycle(pool, cfg, neutral, include_fast=once)
                neutral_ref[0] = neutral
            except Exception as e:                        # одна неудачная проверка не должна останавливать агента
                log("ошибка при проверке:", e)
                pending = []
            if once:
                for t, r in zip(targets, pending):
                    mark = "OK " if r["status"] in GOOD else "!! "
                    print(f"{mark}{t['host']:<40} {S.LABELS.get(r['status'], r['status'])}"
                          + (f" · {r['ms']} мс" if r.get("ms") is not None else "") + (f" · {r['detail']}" if r["detail"] else ""))
        new, bad_key = None, False
        for attempt in range(3):
            try:
                new = link.sync(pending)
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < 2:       # слишком часто (например, только что слала частая проверка)
                    time.sleep(3)
                    continue
                if e.code == 401:
                    log("сервер не принял ключ агента — проверьте ключ или выдайте новый в настройках монитора")
                    bad_key = True
                elif once:
                    log(f"сервер ответил ошибкой {e.code}")
                    return 3
                else:
                    link.offline(pending, f"сервер ответил ошибкой {e.code}")
            except Exception as e:
                if once:
                    log(_why(e))
                    return 3
                link.offline(pending, _why(e) + ("" if cfg is not None else f", повтор через {backoff} с"))
            break
        if bad_key:
            if once:
                return 2
            cfg = None
            time.sleep(60)
            continue
        if new is None:
            if cfg is None:                       # списка ещё нет — проверять нечего, просто пробуем снова
                time.sleep(backoff)
                backoff = min(60, backoff * 2)
            else:                                 # список есть — проверяем по расписанию и копим результаты
                interval = _num(cfg.get("interval"), 5, 3600, 30)
                time.sleep(max(1.0, t0 + interval - time.time()))
            continue
        backoff = 5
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
        cfg = link.cfg or new
        if name != (cfg.get("agent") or {}).get("name"):
            name = (cfg.get("agent") or {}).get("name") or "?"
            log(f"подключён к серверу как «{name}», ресурсов для проверки: {len(cfg.get('targets') or [])}")
        if cfg.get("paused") and first:
            log("монитор на паузе — агент ждёт")
        if first:
            continue                                     # список получен — сразу первая проверка
        interval = _num(cfg.get("interval"), 5, 3600, 30)
        # накопленное без связи — досылаем сразу, не дожидаясь следующих циклов
        while link.backlog_left() and time.time() < t0 + interval - 3:
            try:
                link.sync([])
            except Exception:
                break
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
    ap.add_argument("--private", action="store_true",
                    help="разрешить проверку адресов локальной сети (агент в вашей сети или в филиале через VPN)")
    a = ap.parse_args(argv)

    if a.uninstall:
        return uninstall()
    conf = load_conf()
    server = norm_server(a.server or os.environ.get("SERVER_URL") or conf.get("server"))
    token = (a.token or os.environ.get("AGENT_TOKEN") or conf.get("token") or "").strip()
    ca = a.ca or os.environ.get("AGENT_CA") or conf.get("ca") or None
    private = a.private or os.environ.get("AGENT_PRIVATE", "").strip().lower() in ("1", "yes", "true", "да") \
        or conf.get("private") is True
    if a.save or (a.install and (a.server or a.token)):
        if not server or not token:
            print("Для сохранения нужны и --server, и --token")
            return 1
        save_conf(dict(server=server, token=token, **({"ca": ca} if ca else {}), **({"private": True} if private else {})))
    if a.install:
        if not server or not token:
            print(f"Сначала укажите адрес и ключ: --server ... --token ... (они сохранятся в {CONF_NAME})")
            return 1
        return install()
    if not server or not token:
        ap.print_help()
        print("\nНужны адрес сервера и ключ агента: --server и --token (или SERVER_URL и AGENT_TOKEN).")
        return 1
    log(f"агент ТСПУ-монитора v{S.VERSION}: сервер {server}"
        + ("" if private else "; адреса локальной сети не проверяются (разрешить: --private)"))
    if not private:
        install_guard(server)
    try:
        return run(Link(server, token, ca), once=a.once)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
