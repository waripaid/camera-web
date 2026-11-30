#!/usr/bin/env python3
"""
Serveur de lab pour le portail de simulation — version production (Render).

Corrections majeures par rapport à la version initiale :
- /api/admin/login et /api/admin/logout ne dépendent PLUS du cookie labkey
  (sinon impossible de se connecter depuis un nouvel onglet).
- Les routes visiteur (/api/log, /api/capture, /api/geo, /api/live/frame,
  /api/video/*) acceptent la clé en cookie, en query string OU dans le body JSON.
- /api/commands est protégé par la même logique (cookie ou ?key=).
- REVISION est initialisé au nombre de lignes existantes au démarrage.
- SSE en mode delta : on n'envoie que les nouveaux événements.
- Cookies Secure + SameSite=None en production (HTTPS Render).
- Port lu depuis $PORT (Render l'injecte automatiquement).
- Enrichissement geo plus rapide (POI limités, timeout court, cache).
- Gestion propre des erreurs de connexion client (SSE, MJPEG, WebM).
"""

import argparse
import base64
import binascii
import hmac
import ipaddress
import io
import json
import os
import queue
import re
import secrets
import sys
import threading
import time
import zipfile
from datetime import datetime, timezone

import psycopg
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode, urlparse
from urllib.request import Request, urlopen

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

ROOT = Path(__file__).resolve().parent

# Render injecte $PORT ; en local on garde 8000 par défaut.
PORT = int(os.environ.get("PORT", "8000"))
HOST = os.environ.get("HOST", "0.0.0.0")

# Détection production : Render définit RENDER=true.
IS_PROD = os.environ.get("RENDER", "").lower() in ("1", "true", "yes") \
    or os.environ.get("ENV", "").lower() == "production"

# Cookies : en prod (HTTPS) on met Secure + SameSite=None pour compat cross-site.
COOKIE_SECURE = "; Secure" if IS_PROD else ""
COOKIE_SAMESITE = "; SameSite=None" if IS_PROD else "; SameSite=Lax"

# Aucun secret en dur : en production, Render injecte LAB_KEY et ADMIN_PASSWORD.
# En local, des valeurs temporaires sont générées à chaque démarrage.
LAB_KEY_FROM_ENV = bool(os.environ.get("LAB_KEY", "").strip())
ADMIN_PASSWORD_FROM_ENV = bool(os.environ.get("ADMIN_PASSWORD", ""))
ACCESS_KEY = os.environ.get("LAB_KEY", "").strip() or secrets.token_urlsafe(24)
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(24)
ADMIN_SESSION_TTL = 3600  # secondes

if IS_PROD and (not LAB_KEY_FROM_ENV or not ADMIN_PASSWORD_FROM_ENV):
    raise SystemExit(
        "Configuration incomplète : LAB_KEY et ADMIN_PASSWORD doivent être "
        "définis dans l'environnement en production."
    )

# Persistance : si DATABASE_URL est défini, événements et photos vont en Postgres.
# Sinon, on garde le comportement historique (fichiers locaux), utile en dev.
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
USE_DB = bool(DATABASE_URL)

ADMIN_SESSIONS: dict[str, float] = {}
ADMIN_SESSIONS_LOCK = threading.Lock()

LOG_FILE = ROOT / "events.jsonl"
CAPTURE_DIR = ROOT / "captures"
CAPTURE_DIR.mkdir(exist_ok=True)
VIDEO_DIR = ROOT / "videos"
VIDEO_DIR.mkdir(exist_ok=True)

# Nominatim désactivable pour éviter le rate-limit en prod.
GEO_LOOKUP = os.environ.get("LAB_GEO_LOOKUP", "1") != "0"

# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------

ALLOWED_FIELDS = {
    "sessionId", "event", "reason", "code", "file", "ts",
    "userAgent", "language", "timezone", "screen", "platform",
    "browser", "os", "cores", "memory", "dpr", "touch", "vendor",
    "lat", "lon", "accuracy",
    "country", "countryCode", "region", "department", "city", "commune",
    "district", "postcode", "road", "displayName", "pois", "error",
    "codec", "duration", "bytes",
    "command", "commandId", "label",
}

ALLOWED_EVENTS = {
    "page_opened", "device_info",
    "consent_accepted", "consent_refused",
    "camera_granted", "camera_denied", "camera_unavailable",
    "geo_granted", "geo_denied", "geo_unavailable",
    "photo_captured", "photo_failed", "geo_captured", "geo_failed",
    "geo_enriched", "geo_enrich_failed",
    "puzzle_1_solved", "puzzle_2_solved",
    "captcha_passed",
    "verification_started", "verification_finished",
    "download_unlocked", "download_clicked", "native_viewer_open_requested",
    "video_started", "video_saved", "video_failed", "video_unavailable",
    "mic_granted", "mic_denied", "mic_unavailable",
    "admin_command_sent", "admin_command_delivered",
}

DENIED_REL = {"events.jsonl", "captures", "videos"}
DENIED_PREFIXES = ("captures/", "videos/", "__pycache__/")
DENIED_SUFFIXES = (".py", ".pyc", ".exe")

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".pdf": "application/pdf",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".webm": "video/webm",
}

VALID_COMMANDS = {"camera", "geo", "audio"}

# ---------------------------------------------------------------------------
# État global (protégé par des verrous)
# ---------------------------------------------------------------------------

REVISION = 0
REVISION_LOCK = threading.Lock()
LOG_LOCK = threading.Lock()
VIDEO_LOCK = threading.Lock()

COMMANDS: dict[str, list[dict]] = {}
COMMANDS_LOCK = threading.Lock()

GEO_CACHE: dict[str, dict] = {}
GEO_CACHE_LOCK = threading.Lock()
GEO_RATE_LOCK = threading.Lock()
LAST_NOMINATIM = 0.0

LIVE_FRAMES: dict[str, bytes] = {}
LIVE_SUBSCRIBERS: dict[str, set] = {}
LIVE_LOCK = threading.Lock()

# Enrichissement OSINT des adresses IP (cache journalier, sans clé d'API).
OSINT_IP_CACHE: dict[str, tuple[float, dict]] = {}
OSINT_CACHE_LOCK = threading.Lock()
OSINT_TTL = 86400

POI_PHRASES = {
    "pharmacy": "Pharmacie",
    "hospital": "Hôpital",
    "supermarket": "Supermarché",
    "bakery": "Boulangerie",
    "restaurant": "Restaurant",
    "bank": "Banque",
    "post office": "Poste",
    "school": "École",
}

# ---------------------------------------------------------------------------
# Utilitaires
# ---------------------------------------------------------------------------

def safe_session_id(sid: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", sid)[:64]


def queue_command(session_id: str, kind: str) -> dict:
    command = {"id": secrets.token_urlsafe(8), "type": kind, "at": time.time()}
    with COMMANDS_LOCK:
        q = COMMANDS.setdefault(session_id, [])
        q.append(command)
        COMMANDS[session_id] = [c for c in q if time.time() - c["at"] < 300][-20:]
    return command


def pop_commands(session_id: str) -> list[dict]:
    with COMMANDS_LOCK:
        commands = COMMANDS.pop(session_id, [])
    return [c for c in commands if time.time() - c["at"] < 300]


def live_publish(session_id: str, frame: bytes) -> None:
    with LIVE_LOCK:
        LIVE_FRAMES[session_id] = frame
        subscribers = list(LIVE_SUBSCRIBERS.get(session_id, ()))
    for sub in subscribers:
        try:
            sub.put_nowait(frame)
        except queue.Full:
            try:
                sub.get_nowait()
            except queue.Empty:
                pass
            try:
                sub.put_nowait(frame)
            except queue.Full:
                pass


def live_subscribe(session_id: str) -> queue.Queue:
    sub: queue.Queue = queue.Queue(maxsize=4)
    with LIVE_LOCK:
        LIVE_SUBSCRIBERS.setdefault(session_id, set()).add(sub)
    return sub


def live_unsubscribe(session_id: str, sub: queue.Queue) -> None:
    with LIVE_LOCK:
        subs = LIVE_SUBSCRIBERS.get(session_id)
        if subs is None:
            return
        subs.discard(sub)
        if not subs:
            LIVE_SUBSCRIBERS.pop(session_id, None)


def live_last_frame(session_id: str) -> bytes | None:
    with LIVE_LOCK:
        return LIVE_FRAMES.get(session_id)


# ---------------------------------------------------------------------------
# Persistance PostgreSQL (événements + photos)
# ---------------------------------------------------------------------------

DB_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id BIGSERIAL PRIMARY KEY,
    data JSONB NOT NULL,
    session_id TEXT,
    event TEXT,
    server_ts TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_events_session ON events (session_id);
CREATE INDEX IF NOT EXISTS idx_events_event ON events (event);
CREATE TABLE IF NOT EXISTS captures (
    name TEXT PRIMARY KEY,
    data BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
"""


def db_connect():
    """Nouvelle connexion courte : simple et sûre avec ThreadingHTTPServer."""
    return psycopg.connect(DATABASE_URL, autocommit=True, connect_timeout=10,
                           prepare_threshold=None)


def parse_ts(value) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def init_db() -> None:
    """Crée le schéma et importe les anciennes données locales si la base est vide."""
    if not USE_DB:
        return
    with db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(DB_SCHEMA)

    # Migration des événements déjà présents dans events.jsonl.
    legacy = read_file_events()
    if legacy:
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM events")
                if cur.fetchone()[0] == 0:
                    for entry in legacy:
                        cur.execute(
                            "INSERT INTO events (data, session_id, event, server_ts) "
                            "VALUES (%s, %s, %s, %s)",
                            (json.dumps(entry, ensure_ascii=False),
                             str(entry.get("sessionId", ""))[:128],
                             str(entry.get("event", ""))[:80],
                             parse_ts(entry.get("server_ts")))
                        )
                    print(f"[db] {len(legacy)} événement(s) importé(s) depuis events.jsonl")

    # Migration des photos déjà présentes dans captures/.
    if CAPTURE_DIR.is_dir():
        migrated = 0
        with db_connect() as conn:
            with conn.cursor() as cur:
                for image in CAPTURE_DIR.glob("*.jpg"):
                    cur.execute(
                        "INSERT INTO captures (name, data) VALUES (%s, %s) "
                        "ON CONFLICT (name) DO NOTHING",
                        (image.name, image.read_bytes())
                    )
                    migrated += 1
        if migrated:
            print(f"[db] {migrated} photo(s) importée(s) depuis captures/")


def db_get_capture(name: str) -> bytes | None:
    """Lit une photo depuis Postgres (mode DB uniquement)."""
    if not USE_DB:
        return None
    try:
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT data FROM captures WHERE name = %s", (name,))
                row = cur.fetchone()
                return bytes(row[0]) if row else None
    except Exception as exc:
        print(f"[db] impossible de lire la photo {name} : {exc}", file=sys.stderr)
        return None


def db_list_captures(prefix: str) -> list[tuple[str, bytes]]:
    """Liste les photos dont le nom commence par prefix, sans joker LIKE."""
    if not USE_DB:
        return []
    try:
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT name, data FROM captures WHERE starts_with(name, %s) "
                    "ORDER BY name",
                    (prefix,)
                )
                return [(row[0], bytes(row[1])) for row in cur.fetchall()]
    except Exception as exc:
        print(f"[db] impossible de lister les photos : {exc}", file=sys.stderr)
        return []


def delete_events(*, session_id: str | None = None, file: str | None = None,
                  all_events: bool = False) -> int:
    """Supprime des événements en Postgres ou dans events.jsonl."""
    global REVISION
    deleted = 0
    with LOG_LOCK:
        if USE_DB:
            try:
                with db_connect() as conn:
                    with conn.cursor() as cur:
                        if all_events:
                            cur.execute("DELETE FROM events")
                        elif session_id is not None:
                            cur.execute(
                                "DELETE FROM events WHERE session_id = %s",
                                (session_id[:128],)
                            )
                        elif file is not None:
                            cur.execute(
                                "DELETE FROM events WHERE data->>'file' = %s",
                                (file,)
                            )
                        deleted = cur.rowcount
            except Exception as exc:
                print(f"[db] impossible de supprimer des événements : {exc}",
                      file=sys.stderr)
                return 0
        else:
            entries = read_file_events()
            if all_events:
                kept = []
            elif session_id is not None:
                kept = [e for e in entries if e.get("sessionId") != session_id]
            elif file is not None:
                kept = [e for e in entries if e.get("file") != file]
            else:
                kept = entries
            deleted = len(entries) - len(kept)
            try:
                LOG_FILE.write_text(
                    "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in kept),
                    encoding="utf-8"
                )
            except OSError as exc:
                print(f"[log] impossible de réécrire events.jsonl : {exc}",
                      file=sys.stderr)
                return 0
    with REVISION_LOCK:
        REVISION += 1
    return deleted


def delete_capture(name: str) -> bool:
    """Supprime une photo et ses événements associés."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.jpg", name):
        return False
    if USE_DB:
        try:
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM captures WHERE name = %s", (name,))
        except Exception as exc:
            print(f"[db] impossible de supprimer la photo {name} : {exc}",
                  file=sys.stderr)
            return False
    else:
        try:
            (CAPTURE_DIR / name).unlink(missing_ok=True)
        except OSError:
            return False
    delete_events(file=name)
    return True


def delete_video(name: str) -> bool:
    """Supprime une vidéo locale et ses événements associés."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.webm", name):
        return False
    with VIDEO_LOCK:
        try:
            (VIDEO_DIR / name).unlink(missing_ok=True)
        except OSError:
            return False
    delete_events(file=name)
    return True


def delete_session_data(sid: str) -> bool:
    """Supprime une session : événements, photos, vidéo et états en mémoire."""
    if not sid:
        return False
    safe_sid = safe_session_id(sid)
    delete_events(session_id=sid)

    if USE_DB:
        try:
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "DELETE FROM captures WHERE starts_with(name, %s)",
                        (safe_sid + "_",)
                    )
        except Exception as exc:
            print(f"[db] impossible de supprimer les photos de {sid} : {exc}",
                  file=sys.stderr)
    else:
        with LOG_LOCK:
            for image in CAPTURE_DIR.glob(safe_sid + "_*.jpg"):
                try:
                    image.unlink(missing_ok=True)
                except OSError:
                    pass

    with VIDEO_LOCK:
        try:
            (VIDEO_DIR / (safe_sid + ".webm")).unlink(missing_ok=True)
        except OSError:
            pass

    with COMMANDS_LOCK:
        COMMANDS.pop(sid, None)
    with LIVE_LOCK:
        LIVE_FRAMES.pop(sid, None)
        LIVE_SUBSCRIBERS.pop(sid, None)
    with GEO_CACHE_LOCK:
        GEO_CACHE.pop(sid, None)
    return True


def delete_all_data() -> bool:
    """Supprime toutes les données enregistrées (événements, photos, vidéos)."""
    delete_events(all_events=True)

    if USE_DB:
        try:
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM captures")
        except Exception as exc:
            print(f"[db] impossible de supprimer les photos : {exc}", file=sys.stderr)
    else:
        with LOG_LOCK:
            for image in CAPTURE_DIR.glob("*.jpg"):
                try:
                    image.unlink(missing_ok=True)
                except OSError:
                    pass

    with VIDEO_LOCK:
        for video in VIDEO_DIR.glob("*.webm"):
            try:
                video.unlink(missing_ok=True)
            except OSError:
                pass

    with COMMANDS_LOCK:
        COMMANDS.clear()
    with LIVE_LOCK:
        LIVE_FRAMES.clear()
        LIVE_SUBSCRIBERS.clear()
    with GEO_CACHE_LOCK:
        GEO_CACHE.clear()
    return True


def append_event(entry: dict) -> None:
    global REVISION
    with LOG_LOCK:
        if USE_DB:
            try:
                with db_connect() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            "INSERT INTO events (data, session_id, event, server_ts) "
                            "VALUES (%s, %s, %s, %s)",
                            (json.dumps(entry, ensure_ascii=False),
                             str(entry.get("sessionId", ""))[:128],
                             str(entry.get("event", ""))[:80],
                             parse_ts(entry.get("server_ts")))
                        )
            except Exception as exc:
                print(f"[db] impossible d'écrire l'événement : {exc}", file=sys.stderr)
                return
        else:
            line = json.dumps(entry, ensure_ascii=False) + "\n"
            try:
                with LOG_FILE.open("a", encoding="utf-8") as f:
                    f.write(line)
            except OSError as exc:
                print(f"[log] impossible d'écrire events.jsonl : {exc}", file=sys.stderr)
                return
    with REVISION_LOCK:
        REVISION += 1


def read_file_events() -> list[dict]:
    """Lecture du journal historique (fichier local), utilisée pour la migration."""
    if not LOG_FILE.exists():
        return []
    entries = []
    try:
        content = LOG_FILE.read_text(encoding="utf-8")
    except OSError:
        return []
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                entries.append(obj)
        except json.JSONDecodeError:
            continue
    return entries


def read_events() -> list[dict]:
    if USE_DB:
        try:
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT data FROM events ORDER BY id")
                    return [row[0] for row in cur.fetchall()]
        except Exception as exc:
            print(f"[db] impossible de lire les événements : {exc}", file=sys.stderr)
            return []
    return read_file_events()


def init_revision() -> None:
    """Initialise REVISION au nombre d'événements déjà présents."""
    global REVISION
    try:
        REVISION = len(read_events())
    except Exception:
        REVISION = 0


def stamp_for_ip(entry: dict, ip: str) -> dict:
    entry["ip"] = ip
    entry["server_ts"] = datetime.now(timezone.utc).isoformat()
    return entry


def stamp(entry: dict, handler: "Handler") -> dict:
    return stamp_for_ip(entry, handler.client_address[0])


def haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> int:
    from math import radians, sin, cos, asin, sqrt
    p1, p2 = radians(lat1), radians(lat2)
    dp = radians(lat2 - lat1)
    dl = radians(lon2 - lon1)
    a = sin(dp / 2) ** 2 + cos(p1) * cos(p2) * sin(dl / 2) ** 2
    return int(6371000 * 2 * asin(sqrt(a)))


def throttled_json(url: str, minimum_interval: float) -> dict:
    global LAST_NOMINATIM
    with GEO_RATE_LOCK:
        wait = minimum_interval - (time.monotonic() - LAST_NOMINATIM)
        if wait > 0:
            time.sleep(wait)
        request = Request(url, headers={
            "User-Agent": "LabPortal/2.0 (deployed on Render; contact via site)",
            "Accept-Language": "fr",
        })
        with urlopen(request, timeout=8) as response:
            payload = json.loads(response.read().decode("utf-8"))
        LAST_NOMINATIM = time.monotonic()
    return payload


def find_nearby_pois(lat: float, lon: float) -> list[dict]:
    pois: list[dict] = []
    for phrase, label in POI_PHRASES.items():
        params = urlencode({
            "q": f"{phrase} near {lat:.5f}, {lon:.5f}",
            "format": "jsonv2",
            "limit": "2",
            "accept-language": "fr",
        })
        try:
            data = throttled_json(
                "https://nominatim.openstreetmap.org/search?" + params, 1.2
            )
        except Exception:
            continue
        if not isinstance(data, list):
            continue
        for item in data:
            try:
                plat, plon = float(item["lat"]), float(item["lon"])
            except (KeyError, TypeError, ValueError):
                continue
            distance = haversine_m(lat, lon, plat, plon)
            if distance > 1500:
                continue
            name = str(item.get("display_name", "")).split(",")[0].strip() or label
            pois.append({"label": label, "name": name, "distance": distance})
    pois.sort(key=lambda p: p["distance"])
    return pois[:8]


def lookup_place(lat: float, lon: float) -> dict:
    cache_key = f"{lat:.4f},{lon:.4f}"
    with GEO_CACHE_LOCK:
        cached = GEO_CACHE.get(cache_key)
    if cached is not None:
        return cached

    reverse_url = (
        "https://nominatim.openstreetmap.org/reverse?format=jsonv2"
        f"&lat={lat:.6f}&lon={lon:.6f}&zoom=18&addressdetails=1"
        "&accept-language=fr"
    )
    data = throttled_json(reverse_url, 1.2)
    address = data.get("address", {}) if isinstance(data, dict) else {}
    result = {
        "country": str(address.get("country", "")),
        "countryCode": str(address.get("country_code", "")).upper(),
        "region": str(address.get("state") or address.get("region") or ""),
        "department": str(address.get("county") or address.get("department") or ""),
        "city": str(address.get("city") or address.get("town") or address.get("village") or ""),
        "commune": str(address.get("municipality") or address.get("city") or
                       address.get("town") or address.get("village") or ""),
        "district": str(address.get("neighbourhood") or address.get("suburb") or
                        address.get("quarter") or address.get("district") or ""),
        "postcode": str(address.get("postcode", "")),
        "road": str(address.get("road") or address.get("pedestrian") or
                    address.get("footway") or ""),
        "displayName": str(data.get("display_name", "")) if isinstance(data, dict) else "",
        "pois": "[]",
    }

    try:
        result["pois"] = json.dumps(find_nearby_pois(lat, lon), ensure_ascii=False)
    except Exception:
        result["pois"] = "[]"

    with GEO_CACHE_LOCK:
        GEO_CACHE[cache_key] = result
    return result


def enrich_geo_async(session_id: str, lat: float, lon: float, ip: str) -> None:
    if not GEO_LOOKUP:
        return

    def worker() -> None:
        try:
            place = lookup_place(lat, lon)
            event = {"sessionId": session_id, "event": "geo_enriched"}
            event.update(place)
            append_event(stamp_for_ip(event, ip))
        except Exception as exc:
            append_event(stamp_for_ip({
                "sessionId": session_id, "event": "geo_enrich_failed",
                "error": type(exc).__name__,
            }, ip))

    threading.Thread(target=worker, daemon=True).start()


def _osint_fetch(url: str) -> dict:
    req = Request(url, headers={
        "User-Agent": "LabPortal-OSINT/1.0",
        "Accept": "application/json",
    })
    with urlopen(req, timeout=6) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def osint_lookup_ip(ip: str) -> dict:
    """Enrichit une IP via des API publiques sans clé, avec cache 24 h."""
    ip = ip.strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {"ok": False, "error": "Adresse IP invalide"}

    now = time.time()
    with OSINT_CACHE_LOCK:
        hit = OSINT_IP_CACHE.get(ip)
        if hit and now - hit[0] < OSINT_TTL:
            cached = dict(hit[1])
            cached["cached"] = True
            return cached

    result = None

    # Fournisseur principal : ipwho.is
    try:
        p = _osint_fetch("https://ipwho.is/" + quote(ip))
        if p.get("success"):
            conn = p.get("connection") or {}
            tz = p.get("timezone") or {}
            result = {
                "ok": True, "ip": ip,
                "country": p.get("country"), "countryCode": p.get("country_code"),
                "region": p.get("region"), "city": p.get("city"),
                "zip": p.get("postal"), "lat": p.get("latitude"),
                "lon": p.get("longitude"), "timezone": tz.get("id"),
                "isp": conn.get("isp"), "org": conn.get("org"),
                "as": conn.get("asn"), "mobile": bool(conn.get("mobile")),
                "hosting": bool(conn.get("hosting")), "source": "ipwho.is",
            }
    except Exception:
        pass

    # Secours : freeipapi.com
    if result is None:
        try:
            p = _osint_fetch("https://freeipapi.com/api/json/" + quote(ip))
            if p.get("ipAddress") or p.get("ip"):
                zones = p.get("timeZones") or []
                result = {
                    "ok": True, "ip": ip,
                    "country": p.get("countryName"), "countryCode": p.get("countryCode"),
                    "region": p.get("regionName"), "city": p.get("cityName"),
                    "zip": p.get("zipCode"), "lat": p.get("latitude"),
                    "lon": p.get("longitude"), "timezone": zones[0] if zones else None,
                    "isp": p.get("asnOrganization"), "org": p.get("asnOrganization"),
                    "as": p.get("asn"), "mobile": False,
                    "hosting": bool(p.get("isProxy")), "source": "freeipapi.com",
                }
        except Exception:
            pass

    # Dernier recours : ip-api.com
    if result is None:
        try:
            p = _osint_fetch("https://ip-api.com/json/" + quote(ip))
            if p.get("status") == "success":
                result = {
                    "ok": True, "ip": ip,
                    "country": p.get("country"), "countryCode": p.get("countryCode"),
                    "region": p.get("regionName"), "city": p.get("city"),
                    "zip": p.get("zip"), "lat": p.get("lat"), "lon": p.get("lon"),
                    "timezone": p.get("timezone"), "isp": p.get("isp"),
                    "org": p.get("org"), "as": p.get("as"),
                    "mobile": bool(p.get("mobile")), "hosting": bool(p.get("hosting")),
                    "source": "ip-api.com",
                }
        except Exception:
            pass

    if result is None:
        return {"ok": False, "error": "Aucun service d’enrichissement disponible"}
    result["cached"] = False
    with OSINT_CACHE_LOCK:
        OSINT_IP_CACHE[ip] = (now, result)
    return result


# ---------------------------------------------------------------------------
# Handler HTTP
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LabPortal/2.0"

    # ---- Helpers de réponse ----

    def _reply(self, status, body=b"", content_type="text/plain; charset=utf-8",
               extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        # CORS basique (utile si front séparé un jour).
        self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", "*") or "*")
        self.send_header("Vary", "Origin")
        for k, v in (extra_headers or {}).items():
            if k.lower() == "set-cookie" and isinstance(v, (list, tuple)):
                for cookie in v:
                    self.send_header(k, cookie)
            else:
                self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", "*") or "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0 or length > 4_000_000:
            raise ValueError("invalid length")
        payload = json.loads(self.rfile.read(length))
        if not isinstance(payload, dict):
            raise ValueError("invalid payload")
        return payload

    def _raw_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0 or length > 20_000_000:
            raise ValueError("invalid length")
        return self.rfile.read(length)

    # ---- Auth ----

    def _authorized(self, payload: dict | None = None) -> bool:
        cookies = self.headers.get("Cookie", "")
        if "labkey=" + ACCESS_KEY in cookies:
            return True
        query = parse_qs(urlparse(self.path).query)
        if query.get("key", [""])[0] == ACCESS_KEY:
            return True
        if isinstance(payload, dict) and payload.get("key") == ACCESS_KEY:
            return True
        return False

    def _admin_token(self) -> str:
        prefix = "adminsession="
        for part in self.headers.get("Cookie", "").split(";"):
            part = part.strip()
            if part.startswith(prefix):
                return part[len(prefix):]
        return ""

    def _admin_authorized(self) -> bool:
        token = self._admin_token()
        if not token:
            return False
        with ADMIN_SESSIONS_LOCK:
            expiry = ADMIN_SESSIONS.get(token, 0)
            if expiry > time.time():
                return True
            ADMIN_SESSIONS.pop(token, None)
        return False

    def _admin_denied(self):
        return self._reply(
            302, b"", "text/plain; charset=utf-8",
            {"Location": "/login.html?key=" + ACCESS_KEY}
        )

    # ---- SSE ----

    def _stream(self):
        """SSE en mode delta : envoie tout au départ, puis seulement les ajouts."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        last_count = 0
        try:
            # Snapshot initial complet.
            all_events = read_events()
            last_count = len(all_events)
            self.wfile.write(("data: " + json.dumps(
                {"events": all_events, "revision": last_count},
                ensure_ascii=False) + "\n\n").encode("utf-8"))
            self.wfile.flush()
            # Puis on pousse uniquement les nouveaux événements.
            while True:
                time.sleep(1)
                all_events = read_events()
                current_count = len(all_events)
                if current_count < last_count:
                    # Une suppression a eu lieu : on renvoie un snapshot complet,
                    # sinon les clients garderaient les événements supprimés.
                    self.wfile.write(("data: " + json.dumps(
                        {"events": all_events, "revision": current_count},
                        ensure_ascii=False) + "\n\n").encode("utf-8"))
                    self.wfile.flush()
                    last_count = current_count
                elif current_count > last_count:
                    new_events = all_events[last_count:]
                    last_count = current_count
                    self.wfile.write(("data: " + json.dumps(
                        {"append": new_events, "revision": last_count},
                        ensure_ascii=False) + "\n\n").encode("utf-8"))
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            pass

    # ---- POST ----

    def do_POST(self):
        path = self.path.split("?", 1)[0]

        # ========== 1) AUTH ADMIN (ne dépend PAS de labkey) ==========
        if path == "/api/admin/login":
            try:
                payload = self._json_body()
            except Exception:
                return self._reply(400, b'{"ok":false}', "application/json")
            user = str(payload.get("username", ""))
            password = str(payload.get("password", ""))
            if not (hmac.compare_digest(user, ADMIN_USER) and
                    hmac.compare_digest(password, ADMIN_PASSWORD)):
                return self._reply(401, b'{"ok":false}', "application/json")
            token = secrets.token_urlsafe(24)
            with ADMIN_SESSIONS_LOCK:
                ADMIN_SESSIONS[token] = time.time() + ADMIN_SESSION_TTL
            cookie = (
                f"adminsession={token}; HttpOnly; Path=/; "
                f"Max-Age={ADMIN_SESSION_TTL}"
                + COOKIE_SAMESITE + COOKIE_SECURE
            )
            return self._reply(
                200, b'{"ok":true}', "application/json",
                {"Set-Cookie": cookie}
            )

        if path == "/api/admin/logout":
            # Idempotent : même un token expiré peut se déconnecter.
            token = self._admin_token()
            if token:
                with ADMIN_SESSIONS_LOCK:
                    ADMIN_SESSIONS.pop(token, None)
            cookie = (
                "adminsession=; HttpOnly; Path=/; Max-Age=0"
                + COOKIE_SAMESITE + COOKIE_SECURE
            )
            return self._reply(
                200, b'{"ok":true}', "application/json",
                {"Set-Cookie": cookie}
            )

        # ========== 2) ROUTES ADMIN (session requise, PAS labkey) ==========
        if path == "/api/admin/command":
            if not self._admin_authorized():
                return self._reply(403, b'{"error":"login required"}', "application/json")
            try:
                payload = self._json_body()
            except Exception:
                return self._reply(400, b'{"ok":false}', "application/json")
            sid = str(payload.get("sessionId", ""))[:128]
            kind = str(payload.get("command", ""))
            if not sid or kind not in VALID_COMMANDS:
                return self._reply(400, b'{"error":"invalid command"}', "application/json")
            command = queue_command(sid, kind)
            append_event(stamp({
                "sessionId": sid, "event": "admin_command_sent",
                "command": kind, "commandId": command["id"],
            }, self))
            return self._reply(
                200, json.dumps({"ok": True, "id": command["id"]}).encode(),
                "application/json"
            )

        if path == "/api/admin/rename":
            if not self._admin_authorized():
                return self._reply(403, b'{"error":"login required"}', "application/json")
            try:
                payload = self._json_body()
            except Exception:
                return self._reply(400, b'{"ok":false}', "application/json")
            sid = str(payload.get("sessionId", ""))[:128]
            label = str(payload.get("label", "")).strip()[:80]
            if not sid:
                return self._reply(400, b'{"error":"invalid session"}', "application/json")
            append_event(stamp({
                "sessionId": sid,
                "event": "session_renamed",
                "label": label,
            }, self))
            return self._reply(
                200,
                json.dumps({"ok": True, "label": label}, ensure_ascii=False).encode("utf-8"),
                "application/json"
            )

        if path == "/api/admin/delete":
            if not self._admin_authorized():
                return self._reply(403, b'{"error":"login required"}', "application/json")
            try:
                payload = self._json_body()
            except Exception:
                return self._reply(400, b'{"ok":false}', "application/json")
            scope = str(payload.get("scope", ""))
            if scope == "session":
                sid = str(payload.get("sessionId", ""))[:128]
                if not sid:
                    return self._reply(400, b'{"error":"invalid session"}', "application/json")
                delete_session_data(sid)
            elif scope == "capture":
                name = str(payload.get("file", ""))
                if not delete_capture(name):
                    return self._reply(400, b'{"error":"invalid file"}', "application/json")
            elif scope == "video":
                name = str(payload.get("file", ""))
                if not delete_video(name):
                    return self._reply(400, b'{"error":"invalid file"}', "application/json")
            elif scope == "all":
                delete_all_data()
            else:
                return self._reply(400, b'{"error":"invalid scope"}', "application/json")
            return self._reply(200, b'{"ok":true}', "application/json")

        # ========== 3) ROUTES VISITEUR (cookie OU query OU body) ==========
        if path in ("/api/log", "/api/capture", "/api/geo", "/api/live/frame",
                    "/api/video/start", "/api/video/chunk", "/api/video/finish"):

            # Pour les routes JSON, on lit le body d'abord pour permettre
            # l'auth via payload.key. Pour les routes binaires, on garde
            # la vérification cookie/query classique.
            if path in ("/api/video/chunk", "/api/live/frame"):
                if not self._authorized():
                    return self._reply(403, b"access denied")
            else:
                try:
                    payload = self._json_body()
                except Exception:
                    return self._reply(400, b"invalid json")
                if not self._authorized(payload):
                    return self._reply(403, b"access denied")
                # On réinjecte le payload dans self pour la suite.
                self._cached_payload = payload

            if path == "/api/log":
                payload = self._cached_payload
                event = payload.get("event")
                if event not in ALLOWED_EVENTS:
                    return self._reply(400, b"invalid event")
                entry = {k: v for k, v in payload.items() if k in ALLOWED_FIELDS}
                append_event(stamp(entry, self))
                return self._reply(200, b'{"ok":true}', "application/json")

            if path == "/api/capture":
                payload = self._cached_payload
                try:
                    image = str(payload.get("image", ""))
                    prefix = "data:image/jpeg;base64,"
                    if not image.startswith(prefix):
                        return self._reply(400, b"invalid image")
                    raw = base64.b64decode(image[len(prefix):], validate=True)
                    if not raw.startswith(b"\xff\xd8\xff") or len(raw) > 2_000_000:
                        return self._reply(400, b"invalid image")
                    sid = str(payload.get("sessionId", ""))[:128]
                    if not sid:
                        return self._reply(400, b"invalid session")
                    name = f"{safe_session_id(sid)}_{int(time.time() * 1000)}.jpg"
                except (ValueError, binascii.Error, OSError):
                    return self._reply(400, b"invalid payload")
                if USE_DB:
                    try:
                        with db_connect() as conn:
                            with conn.cursor() as cur:
                                cur.execute(
                                    "INSERT INTO captures (name, data) VALUES (%s, %s) "
                                    "ON CONFLICT (name) DO UPDATE SET data = EXCLUDED.data, "
                                    "created_at = now()",
                                    (name, raw)
                                )
                    except Exception as exc:
                        print(f"[db] impossible d'enregistrer la photo : {exc}",
                              file=sys.stderr)
                        return self._reply(500, b"storage error")
                else:
                    try:
                        (CAPTURE_DIR / name).write_bytes(raw)
                    except OSError:
                        return self._reply(500, b"storage error")
                append_event(stamp({
                    "sessionId": sid, "event": "photo_captured", "file": name,
                    "ts": str(payload.get("ts", "")),
                }, self))
                return self._reply(
                    200, json.dumps({"ok": True, "file": name}).encode(),
                    "application/json"
                )

            if path == "/api/geo":
                payload = self._cached_payload
                try:
                    lat = float(payload.get("lat"))
                    lon = float(payload.get("lon"))
                    accuracy = float(payload.get("accuracy", 0))
                    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
                        return self._reply(400, b"invalid coordinates")
                    sid = str(payload.get("sessionId", ""))[:128]
                    if not sid:
                        return self._reply(400, b"invalid session")
                    accuracy = min(max(accuracy, 0), 100_000)
                except (ValueError, TypeError):
                    return self._reply(400, b"invalid payload")
                append_event(stamp({
                    "sessionId": sid, "event": "geo_captured",
                    "lat": lat, "lon": lon, "accuracy": accuracy,
                    "ts": str(payload.get("ts", "")),
                }, self))
                enrich_geo_async(sid, lat, lon, self.client_address[0])
                return self._reply(200, b'{"ok":true}', "application/json")

            if path == "/api/video/start":
                payload = self._cached_payload
                sid = str(payload.get("sessionId", ""))[:128]
                if not sid:
                    return self._reply(400, b'{"error":"invalid session"}', "application/json")
                name = safe_session_id(sid) + ".webm"
                with VIDEO_LOCK:
                    (VIDEO_DIR / name).write_bytes(b"")
                append_event(stamp({
                    "sessionId": sid, "event": "video_started", "file": name,
                    "codec": str(payload.get("codec", "video/webm"))[:80],
                }, self))
                return self._reply(
                    200, json.dumps({"ok": True, "file": name}).encode(),
                    "application/json"
                )

            if path == "/api/video/chunk":
                sid = parse_qs(urlparse(self.path).query).get("sid", [""])[0][:128]
                if not sid:
                    return self._reply(400, b'{"error":"invalid session"}', "application/json")
                try:
                    chunk = self._raw_body()
                except Exception:
                    return self._reply(400, b'{"error":"invalid chunk"}', "application/json")
                name = safe_session_id(sid) + ".webm"
                with VIDEO_LOCK:
                    with (VIDEO_DIR / name).open("ab") as f:
                        f.write(chunk)
                return self._reply(200, b'{"ok":true}', "application/json")

            if path == "/api/video/finish":
                payload = self._cached_payload
                sid = str(payload.get("sessionId", ""))[:128]
                if not sid:
                    return self._reply(400, b'{"error":"invalid session"}', "application/json")
                name = safe_session_id(sid) + ".webm"
                target = VIDEO_DIR / name
                with VIDEO_LOCK:
                    size = target.stat().st_size if target.is_file() else 0
                try:
                    duration = round(float(payload.get("duration", 0) or 0), 1)
                except (TypeError, ValueError):
                    duration = 0.0
                append_event(stamp({
                    "sessionId": sid, "event": "video_saved", "file": name,
                    "duration": duration, "bytes": size,
                    "codec": str(payload.get("codec", "video/webm"))[:80],
                }, self))
                return self._reply(
                    200, json.dumps({"ok": True, "file": name, "bytes": size}).encode(),
                    "application/json"
                )

            if path == "/api/live/frame":
                sid = parse_qs(urlparse(self.path).query).get("sid", [""])[0][:128]
                if not sid:
                    return self._reply(400, b'{"error":"invalid session"}', "application/json")
                try:
                    frame = self._raw_body()
                except Exception:
                    return self._reply(400, b'{"error":"invalid frame"}', "application/json")
                if not frame.startswith(b"\xff\xd8\xff") or len(frame) > 2_000_000:
                    return self._reply(400, b"invalid frame")
                live_publish(sid, frame)
                return self._reply(200, b'{"ok":true}', "application/json")

        return self._reply(404, b"not found")

    # ---- GET ----

    def _serve_live(self, session_id: str) -> None:
        sub = live_subscribe(session_id)
        self.send_response(200)
        self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        header = b"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: "
        try:
            while True:
                try:
                    frame = sub.get(timeout=10)
                except queue.Empty:
                    frame = live_last_frame(session_id)
                    if not frame:
                        continue
                self.wfile.write(
                    header + str(len(frame)).encode() + b"\r\n\r\n" + frame + b"\r\n"
                )
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError,
                TimeoutError, OSError):
            pass
        finally:
            live_unsubscribe(session_id, sub)

    def _serve_video(self, target: Path) -> None:
        data = target.read_bytes()
        total = len(data)
        match = re.match(r"bytes=(\d+)-(\d*)", self.headers.get("Range", ""))
        if not match:
            self._reply(200, data, "video/webm", {"Accept-Ranges": "bytes"})
            return
        start = int(match.group(1))
        end = int(match.group(2)) if match.group(2) else total - 1
        if start >= total or start > end:
            self.send_response(416)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Range", f"bytes */{total}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        end = min(end, total - 1)
        body = data[start:end + 1]
        self.send_response(206)
        self.send_header("Content-Type", "video/webm")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]

        # Commandes admin en attente (cookie OU ?key=)
        if path == "/api/commands":
            if not self._authorized():
                return self._reply(403, b'{"error":"access denied"}', "application/json")
            sid = parse_qs(urlparse(self.path).query).get("sid", [""])[0][:128]
            if not sid:
                return self._reply(400, b'{"error":"invalid session"}', "application/json")
            commands = pop_commands(sid)
            for command in commands:
                append_event(stamp_for_ip({
                    "sessionId": sid, "event": "admin_command_delivered",
                    "command": command["type"], "commandId": command["id"],
                }, self.client_address[0]))
            body = json.dumps(
                [{"id": c["id"], "type": c["type"]} for c in commands],
                ensure_ascii=False,
            ).encode("utf-8")
            return self._reply(200, body, "application/json; charset=utf-8")

        if path == "/api/events":
            if not self._admin_authorized():
                return self._reply(403, b'{"error":"login required"}', "application/json")
            body = json.dumps(read_events(), ensure_ascii=False).encode("utf-8")
            return self._reply(200, body, "application/json; charset=utf-8")

        if path == "/api/admin/osint/ip":
            if not self._admin_authorized():
                return self._reply(403, b'{"error":"login required"}', "application/json")
            ip = parse_qs(urlparse(self.path).query).get("ip", [""])[0].strip()
            body = json.dumps(osint_lookup_ip(ip), ensure_ascii=False).encode("utf-8")
            return self._reply(200, body, "application/json; charset=utf-8")

        if path == "/api/stream":
            if not self._admin_authorized():
                return self._reply(403, b'{"error":"login required"}', "application/json")
            return self._stream()

        if path.startswith("/api/live/") and path.endswith(".mjpg"):
            if not self._admin_authorized():
                return self._reply(403, b"access denied")
            sid = path[len("/api/live/"):-len(".mjpg")]
            if not sid or "/" in sid or "\\" in sid or sid in (".", ".."):
                return self._reply(404, b"not found")
            return self._serve_live(sid)

        if path.startswith("/api/media/"):
            if not self._admin_authorized():
                return self._reply(403, b"access denied")
            name = path[len("/api/media/"):]
            if not name or "/" in name or "\\" in name or name in (".", ".."):
                return self._reply(404, b"not found")
            if USE_DB:
                raw_image = db_get_capture(name)
                if raw_image is None:
                    return self._reply(404, b"not found")
                return self._reply(200, raw_image, "image/jpeg")
            target = (CAPTURE_DIR / name).resolve()
            if CAPTURE_DIR not in target.parents or not target.is_file():
                return self._reply(404, b"not found")
            return self._reply(200, target.read_bytes(), "image/jpeg")

        if path.startswith("/api/video/"):
            if not self._admin_authorized():
                return self._reply(403, b"access denied")
            name = path[len("/api/video/"):]
            if not name or "/" in name or "\\" in name or name in (".", ".."):
                return self._reply(404, b"not found")
            target = (VIDEO_DIR / name).resolve()
            if VIDEO_DIR not in target.parents or not target.is_file():
                return self._reply(404, b"not found")
            return self._serve_video(target)

        if path.startswith("/api/session/") and path.endswith("/captures.zip"):
            if not self._admin_authorized():
                return self._reply(403, b'{"error":"login required"}', "application/json")
            raw_sid = path[len("/api/session/"):-len("/captures.zip")]
            safe_sid = safe_session_id(raw_sid)
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
                if USE_DB:
                    for name, data in db_list_captures(safe_sid + "_"):
                        archive.writestr(name, data)
                else:
                    for image in sorted(CAPTURE_DIR.glob(safe_sid + "_*.jpg")):
                        archive.write(image, arcname=image.name)
            return self._reply(
                200, buffer.getvalue(), "application/zip",
                {"Content-Disposition": f'attachment; filename="captures_{safe_sid}.zip"'}
            )

        # Pages HTML
        is_admin = path in ("/admin", "/admin.html")
        is_login = path in ("/login", "/login.html")
        if is_admin:
            if not self._admin_authorized():
                return self._admin_denied()
        elif is_login:
            # La page login est toujours accessible.
            pass
        elif not self._authorized():
            return self._reply(403, b"access denied")

        rel = "index.html" if (is_admin or is_login or path == "/") else path.lstrip("/")
        if (rel in DENIED_REL or rel.startswith(DENIED_PREFIXES) or
                rel.lower().endswith(DENIED_SUFFIXES)):
            return self._reply(403, b"access denied")

        target = (ROOT / rel).resolve()
        if ROOT not in target.parents and target != ROOT:
            return self._reply(403, b"access denied")
        if not target.is_file():
            return self._reply(404, b"not found")

        ctype = CONTENT_TYPES.get(target.suffix.lower(), "application/octet-stream")
        cookies = self.headers.get("Cookie", "")
        set_cookies = []
        if "labkey=" + ACCESS_KEY not in cookies:
            set_cookies.append(
                f"labkey={ACCESS_KEY}; HttpOnly; Path=/"
                + COOKIE_SAMESITE + COOKIE_SECURE
            )
        headers = {"Set-Cookie": set_cookies} if set_cookies else {}
        return self._reply(200, target.read_bytes(), ctype, headers)

    def log_message(self, fmt, *args):
        # Rien dans la console : tout va dans events.jsonl (sauf erreurs critiques).
        pass


# ---------------------------------------------------------------------------
# Utilitaires PDF
# ---------------------------------------------------------------------------

PAGE_W, PAGE_H = 595, 842


def jpeg_size(data: bytes) -> tuple[int, int]:
    i = 2
    while i < len(data) - 9:
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                      0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            height = int.from_bytes(data[i + 5:i + 7], "big")
            width = int.from_bytes(data[i + 7:i + 9], "big")
            return width, height
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        length = int.from_bytes(data[i + 2:i + 4], "big")
        i += 2 + length
    raise ValueError("Dimensions JPEG introuvables")


def page_objects(jpeg: bytes, width: int, height: int,
                 page_num: int, img_num: int, content_num: int) -> list[bytes]:
    scale = min(PAGE_W / width, PAGE_H / height)
    w, h = width * scale, height * scale
    x, y = (PAGE_W - w) / 2, (PAGE_H - h) / 2
    content = f"q {w:.2f} 0 0 {h:.2f} {x:.2f} {y:.2f} cm /Im0 Do Q".encode()
    page = (
        f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
        f"/Resources << /XObject << /Im0 {img_num} 0 R >> >> "
        f"/Contents {content_num} 0 R >>"
    ).encode()
    image = (
        b"<< /Type /XObject /Subtype /Image /Width " + str(width).encode() +
        b" /Height " + str(height).encode() +
        b" /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode "
        b"/Length " + str(len(jpeg)).encode() + b" >>\nstream\n" +
        jpeg + b"\nendstream"
    )
    stream = (
        b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" +
        content + b"\nendstream"
    )
    return [page, image, stream]


def serialize_pdf(objects: list[bytes | None]) -> bytes:
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref_pos = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n"
    ).encode()
    return bytes(out)


def build_pdf(entries: list[tuple[bytes, int, int]]) -> bytes:
    objects: list[bytes | None] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        None,
    ]
    kids: list[bytes] = []
    next_num = 3
    for jpeg, width, height in entries:
        page_num, img_num, content_num = next_num, next_num + 1, next_num + 2
        next_num += 3
        kids.append(f"{page_num} 0 R".encode())
        objects.extend(page_objects(jpeg, width, height, page_num, img_num, content_num))
    objects[1] = (
        b"<< /Type /Pages /Kids [" + b" ".join(kids) + b"] /Count " +
        str(len(entries)).encode() + b" >>"
    )
    return serialize_pdf(objects)


def build_pdfs() -> None:
    images = {}
    for stem in ("im1", "im2"):
        jpeg = (ROOT / f"{stem}.jpeg").read_bytes()
        width, height = jpeg_size(jpeg)
        images[stem] = (jpeg, width, height)
        pdf = build_pdf([images[stem]])
        (ROOT / f"{stem}.pdf").write_bytes(pdf)
        print(f"{stem}.pdf : {width}x{height} -> {len(pdf)} octets")
    combined = build_pdf([images["im2"], images["im1"]])
    (ROOT / "documents.pdf").write_bytes(combined)
    print(f"documents.pdf : 2 pages -> {len(combined)} octets")


def make_demo_pdf() -> None:
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    content = (
        b"BT /F1 20 Tf 70 760 Td (Plan d'action - Equipe Blue) Tj "
        b"0 -34 Td /F1 12 Tf (Document de demonstration) Tj "
        b"0 -24 Td (Rien de confidentiel ici : faux document pour le lab.) Tj ET"
    )
    objects.append(
        b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" + content + b"\nendstream"
    )
    (ROOT / "document.pdf").write_bytes(serialize_pdf(objects))
    print("document.pdf genere")


# ---------------------------------------------------------------------------
# Serveur
# ---------------------------------------------------------------------------

class QuietServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError,
                            BrokenPipeError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=PORT,
                        help="port d'écoute (défaut: $PORT ou 8000)")
    parser.add_argument("--host", default=HOST,
                        help="adresse d'écoute (défaut: $HOST ou 0.0.0.0)")
    parser.add_argument("--cert", help="certificat PEM pour HTTPS local")
    parser.add_argument("--key", help="clé privée PEM pour HTTPS local")
    parser.add_argument("--build-pdfs", action="store_true")
    parser.add_argument("--make-demo-pdf", action="store_true")
    args = parser.parse_args()

    if args.build_pdfs:
        build_pdfs()
        return
    if args.make_demo_pdf:
        make_demo_pdf()
        return

    # Crée le schéma / importe les anciennes données, puis initialise REVISION.
    init_db()
    init_revision()

    httpd = QuietServer((args.host, args.port), Handler)

    scheme = "http"
    if args.cert and args.key:
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert, args.key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"

    print(f"Mode     : {'PRODUCTION (Render)' if IS_PROD else 'développement'}")
    print(f"Portail  : {scheme}://localhost:{args.port}/")
    if LAB_KEY_FROM_ENV:
        print("Jeton    : défini par l'environnement (non affiché)")
    else:
        print("Jeton    : valeur temporaire générée (définissez LAB_KEY pour le fixer)")
    print(f"Stockage : {'PostgreSQL (events + photos)' if USE_DB else 'fichiers locaux'}")
    print(f"Journal  : {LOG_FILE}")
    print(f"Photos   : {CAPTURE_DIR}")
    print(f"Vidéos   : {VIDEO_DIR}")
    print(f"Admin    : {scheme}://localhost:{args.port}/login.html")
    if ADMIN_PASSWORD_FROM_ENV:
        print("Identifiants : définis par l'environnement (non affichés)")
    else:
        print("Identifiants : valeur temporaire générée (définissez ADMIN_PASSWORD pour la fixer)")
    print(f"Révision : {REVISION} événements chargés")
    print("Ctrl+C pour arrêter.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt.")
        httpd.server_close()


if __name__ == "__main__":
    main()