#!/usr/bin/env python3
"""
Serveur de lab pour le portail de simulation.

- Sert les fichiers statiques du dossier.
- Consentement explicite (case a cocher distincte des invites navigateur)
  avant toute capture : le refus ne change pas l'acces aux documents.
- POST /api/capture : photo JPEG de la webcam du visiteur consentant.
- POST /api/geo : coordonnees GPS precises du visiteur consentant.
- POST /api/video/* : video WebM enregistree en direct, morceau par morceau.
- POST /api/live/frame : image JPEG haute frequence pour le direct (en memoire).
- GET /api/live/<sid>.mjpg : flux MJPEG continu, type caméra de surveillance.
- POST /api/log : evenements de permission, de consentement et de capture.
- GET /api/events : journal complet (JSON), protege par une session admin.
- GET /api/stream : flux SSE temps reel, protege par une session admin.
- GET /api/media/<fichier> : photos enregistrees, admin uniquement.
- GET /api/video/<fichier> : videos enregistrees, admin uniquement.
- GET /api/live/<sid>.mjpg : direct continu (multipart/x-mixed-replace), admin.
- Enrichissement geo (pays, ville, quartier, lieux proches) via Nominatim,
  asynchrone et mis en cache.
- Sert /login.html : connexion (admin / [REDACTED]) puis /admin.html.
- Utilitaires PDF integres (anciens jpg_to_pdf.py et make_pdf.py).
- Optionnel : HTTPS avec --cert et --key (obligatoire si accede depuis une
  autre machine que localhost, car getUserMedia/geolocation exigent un
  contexte securise).

Usage :
    python server.py
    python server.py --port 8443 --cert cert.pem --key key.pem
    python server.py --build-pdfs      # im1.pdf, im2.pdf, documents.pdf
    python server.py --make-demo-pdf   # document.pdf
"""

import argparse
import base64
import binascii
import hmac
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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
ACCESS_KEY = os.environ.get("LAB_KEY") or secrets.token_urlsafe(9)
# Identifiants de la page admin (lab uniquement).
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "[REDACTED]")
ADMIN_SESSION_TTL = 3600  # secondes
ADMIN_SESSIONS: dict[str, float] = {}  # jeton -> expiration epoch
LOG_FILE = ROOT / "events.jsonl"
CAPTURE_DIR = ROOT / "captures"
CAPTURE_DIR.mkdir(exist_ok=True)
VIDEO_DIR = ROOT / "videos"
VIDEO_DIR.mkdir(exist_ok=True)
# Mettre LAB_GEO_LOOKUP=0 pour desactiver les appels OpenStreetMap.
GEO_LOOKUP = os.environ.get("LAB_GEO_LOOKUP", "1") != "0"

# Champs autorises dans le log.
ALLOWED_FIELDS = {
    "sessionId", "event", "reason", "code", "file", "ts",
    # Informations passives du navigateur : aucune permission necessaire.
    "userAgent", "language", "timezone", "screen", "platform",
    "browser", "os", "cores", "memory", "dpr", "touch", "vendor",
    # Coordonnees transmises uniquement apres consentement explicite.
    "lat", "lon", "accuracy",
    # Enrichissement de la position (OpenStreetMap / Overpass).
    "country", "countryCode", "region", "department", "city", "commune",
    "district", "postcode", "road", "displayName", "pois", "error",
    # Video WebM.
    "codec", "duration", "bytes",
    # Commandes admin envoyees au visiteur.
    "command", "commandId",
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
# Fichiers jamais servis aux visiteurs du portail (admin uniquement via API).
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
}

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

# Direct continu (MJPEG) : dernieres images et spectateurs par session.
LIVE_FRAMES: dict[str, bytes] = {}
LIVE_SUBSCRIBERS: dict[str, set] = {}
LIVE_LOCK = threading.Lock()

# "Special phrases" Nominatim : une requete par categorie, resultats les plus proches.
# Overpass etant frequently indisponible en local, Nominatim sert de source unique.
POI_PHRASES = {
    "pharmacy": "Pharmacie",
    "hospital": "Hopital",
    "department store": "Grand magasin",
    "mall": "Centre commercial",
    "supermarket": "Supermarche",
    "bakery": "Boulangerie",
    "restaurant": "Restaurant",
    "bank": "Banque",
    "post office": "Poste",
    "school": "Ecole",
}


VALID_COMMANDS = {"camera", "geo", "audio"}


def safe_session_id(sid: str) -> str:
    """Nom de fichier stable et sans traversee pour un identifiant de session."""
    return re.sub(r"[^A-Za-z0-9_-]", "_", sid)[:64]


def queue_command(session_id: str, kind: str) -> dict:
    """Ajoute une commande admin pour la session, avec expiration et limite."""
    command = {"id": secrets.token_urlsafe(8), "type": kind, "at": time.time()}
    with COMMANDS_LOCK:
        queue = COMMANDS.setdefault(session_id, [])
        queue.append(command)
        COMMANDS[session_id] = [c for c in queue if time.time() - c["at"] < 300][-20:]
    return command


def pop_commands(session_id: str) -> list[dict]:
    """Recupere et consomme les commandes en attente d'une session."""
    with COMMANDS_LOCK:
        commands = COMMANDS.pop(session_id, [])
    return [c for c in commands if time.time() - c["at"] < 300]


def live_publish(session_id: str, frame: bytes) -> None:
    """Diffuse une image a tous les spectateurs du direct de cette session."""
    with LIVE_LOCK:
        LIVE_FRAMES[session_id] = frame
        subscribers = list(LIVE_SUBSCRIBERS.get(session_id, ()))
    for sub in subscribers:
        try:
            sub.put_nowait(frame)
        except queue.Full:
            # On elimine l'image la plus ancienne pour rester en temps reel.
            try:
                sub.get_nowait()
            except queue.Empty:
                pass
            try:
                sub.put_nowait(frame)
            except queue.Full:
                pass


def live_subscribe(session_id: str) -> queue.Queue:
    """Abonne un spectateur au flux de la session."""
    sub: queue.Queue = queue.Queue(maxsize=4)
    with LIVE_LOCK:
        LIVE_SUBSCRIBERS.setdefault(session_id, set()).add(sub)
    return sub


def live_unsubscribe(session_id: str, sub: queue.Queue) -> None:
    """Retire un spectateur et libere la session s'il etait le dernier."""
    with LIVE_LOCK:
        subscribers = LIVE_SUBSCRIBERS.get(session_id)
        if subscribers is None:
            return
        subscribers.discard(sub)
        if not subscribers:
            LIVE_SUBSCRIBERS.pop(session_id, None)


def live_last_frame(session_id: str) -> bytes | None:
    with LIVE_LOCK:
        return LIVE_FRAMES.get(session_id)


def append_event(entry: dict) -> None:
    """Ajoute une ligne au journal et notifie les clients SSE."""
    global REVISION
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    with LOG_LOCK:
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(line)
    with REVISION_LOCK:
        REVISION += 1


def read_events() -> list[dict]:
    """Lit le journal JSONL en ignorant les lignes eventuellement corrompues."""
    if not LOG_FILE.exists():
        return []
    entries = []
    for line in LOG_FILE.read_text(encoding="utf-8").splitlines():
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


def stamp(entry: dict, handler: "Handler") -> dict:
    """Complete un evenement avec l'IP et l'horodatage serveur."""
    return stamp_for_ip(entry, handler.client_address[0])


def stamp_for_ip(entry: dict, ip: str) -> dict:
    """Variante de stamp utilisable depuis un thread de geocodage."""
    entry["ip"] = ip
    entry["server_ts"] = datetime.now(timezone.utc).isoformat()
    return entry


def haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> int:
    """Distance approximative en metres entre deux points GPS."""
    from math import radians, sin, cos, asin, sqrt
    p1, p2 = radians(lat1), radians(lat2)
    dp = radians(lat2 - lat1)
    dl = radians(lon2 - lon1)
    a = sin(dp / 2) ** 2 + cos(p1) * cos(p2) * sin(dl / 2) ** 2
    return int(6371000 * 2 * asin(sqrt(a)))


def throttled_json(url: str, minimum_interval: float) -> dict:
    """GET JSON avec User-Agent, timeout et au plus une requete par seconde."""
    global LAST_NOMINATIM
    with GEO_RATE_LOCK:
        wait = minimum_interval - (time.monotonic() - LAST_NOMINATIM)
        if wait > 0:
            time.sleep(wait)
        request = Request(url, headers={
            "User-Agent": "LabPortal/1.1 (lab local; consentement explicite)",
            "Accept-Language": "fr",
        })
        with urlopen(request, timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
        LAST_NOMINATIM = time.monotonic()
    return payload


def find_nearby_pois(lat: float, lon: float) -> list[dict]:
    """Lieux proches via les 'special phrases' de Nominatim (fiable en local)."""
    pois: list[dict] = []
    for phrase, label in POI_PHRASES.items():
        params = urlencode({
            "q": f"{phrase} near {lat:.5f}, {lon:.5f}",
            "format": "jsonv2",
            "limit": "3",
            "accept-language": "fr",
        })
        try:
            data = throttled_json(
                "https://nominatim.openstreetmap.org/search?" + params, 1.1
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
    return pois[:10]


def lookup_place(lat: float, lon: float) -> dict:
    """Reverse-geocodage et lieux proches via Nominatim."""
    cache_key = f"{lat:.4f},{lon:.4f}"
    with GEO_CACHE_LOCK:
        cached = GEO_CACHE.get(cache_key)
    if cached is not None:
        return cached

    result: dict = {}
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

    # Commerces, pharmacies, services dans un rayon d'environ 1,5 km.
    try:
        result["pois"] = json.dumps(find_nearby_pois(lat, lon), ensure_ascii=False)
    except Exception:
        # Le geocodage de base reste disponible meme si la recherche de lieux echoue.
        result["pois"] = "[]"

    with GEO_CACHE_LOCK:
        GEO_CACHE[cache_key] = result
    return result


def enrich_geo_async(session_id: str, lat: float, lon: float, ip: str) -> None:
    """Lance l'enrichissement en arriere-plan pour ne pas retarder le visiteur."""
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


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LabPortal/1.1"

    def _reply(self, status, body=b"", content_type="text/plain; charset=utf-8",
               extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra_headers or {}).items():
            if k.lower() == "set-cookie" and isinstance(v, (list, tuple)):
                for cookie in v:
                    self.send_header(k, cookie)
            else:
                self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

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

    def _authorized(self):
        cookies = self.headers.get("Cookie", "")
        if "labkey=" + ACCESS_KEY in cookies:
            return True
        query = parse_qs(urlparse(self.path).query)
        return query.get("key", [""])[0] == ACCESS_KEY

    def _admin_token(self):
        prefix = "adminsession="
        for part in self.headers.get("Cookie", "").split(";"):
            part = part.strip()
            if part.startswith(prefix):
                return part[len(prefix):]
        return ""

    def _admin_authorized(self):
        token = self._admin_token()
        expiry = ADMIN_SESSIONS.get(token, 0)
        if expiry > time.time():
            return True
        if token:
            ADMIN_SESSIONS.pop(token, None)
        return False

    def _admin_denied(self):
        # Redirection vers la vue connexion de index.html (aucun HTML ici).
        return self._reply(
            302, b"", "text/plain; charset=utf-8",
            {"Location": "/login.html?key=" + ACCESS_KEY}
        )

    def _stream(self):
        """Flux Server-Sent Events : pousse le journal des qu'il change."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        last_seen = -1
        try:
            while True:
                with REVISION_LOCK:
                    current = REVISION
                if current != last_seen:
                    last_seen = current
                    payload = json.dumps(
                        {"events": read_events(), "revision": current},
                        ensure_ascii=False,
                    )
                    self.wfile.write(("data: " + payload + "\n\n").encode("utf-8"))
                    self.wfile.flush()
                time.sleep(1)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            pass

    def do_POST(self):
        if not self._authorized():
            return self._reply(403, b"access denied")

        path = self.path.split("?", 1)[0]

        # Connexion admin : identifiant + mot de passe.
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
            ADMIN_SESSIONS[token] = time.time() + ADMIN_SESSION_TTL
            return self._reply(
                200, b'{"ok":true}', "application/json",
                {"Set-Cookie":
                 f"adminsession={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={ADMIN_SESSION_TTL}"}
            )

        if path == "/api/admin/logout":
            if not self._admin_authorized():
                return self._reply(403, b"access denied")
            ADMIN_SESSIONS.pop(self._admin_token(), None)
            return self._reply(
                200, b'{"ok":true}', "application/json",
                {"Set-Cookie": "adminsession=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"}
            )

        # Commande admin : demande au visiteur d'ouvrir une invite navigateur.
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

        # Video WebM : demarrage, morceaux recus en direct, puis finalisation.
        if path == "/api/video/start":
            try:
                payload = self._json_body()
            except Exception:
                return self._reply(400, b'{"ok":false}', "application/json")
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
            try:
                payload = self._json_body()
            except Exception:
                return self._reply(400, b'{"ok":false}', "application/json")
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

        # Images haute frequence pour le direct :.mem only, jamais journalisees.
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

        # Photo webcam : uniquement appelee apres consentement explicite cote client.
        if path == "/api/capture":
            try:
                payload = self._json_body()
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
                safe_sid = safe_session_id(sid)
                name = f"{safe_sid}_{int(time.time() * 1000)}.jpg"
                (CAPTURE_DIR / name).write_bytes(raw)
            except (ValueError, binascii.Error, OSError):
                return self._reply(400, b"invalid payload")
            append_event(stamp({
                "sessionId": sid, "event": "photo_captured", "file": name,
                "ts": str(payload.get("ts", "")),
            }, self))
            return self._reply(
                200, json.dumps({"ok": True, "file": name}).encode(),
                "application/json"
            )

        # Position precise : uniquement apres consentement explicite cote client.
        if path == "/api/geo":
            try:
                payload = self._json_body()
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

        if path != "/api/log":
            return self._reply(404, b"not found")

        try:
            payload = self._json_body()
        except Exception:
            return self._reply(400, b"invalid json")

        event = payload.get("event")
        if event not in ALLOWED_EVENTS:
            return self._reply(400, b"invalid event")

        entry = {k: v for k, v in payload.items() if k in ALLOWED_FIELDS}
        append_event(stamp(entry, self))
        return self._reply(200, b'{"ok":true}', "application/json")

    def _serve_live(self, session_id: str) -> None:
        """Flux MJPEG continu : pousse chaque image des qu'elle arrive."""
        sub = live_subscribe(session_id)
        self.send_response(200)
        self.send_header("Content-Type",
                         "multipart/x-mixed-replace; boundary=frame")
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
                    # Rien de nouveau : on renvoie la derniere image pour maintenir
                    # le flux actif (comme un flux de surveillance).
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
        """Sert un WebM avec prise en charge des requetes Range (lecteur video)."""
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

        # Commandes admin en attente pour le visiteur (jeton key suffit).
        if path == "/api/commands":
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

        # API privee : journal complet au format JSON.
        if path == "/api/events":
            if not self._admin_authorized():
                return self._reply(403, b'{"error":"login required"}', "application/json")
            body = json.dumps(read_events(), ensure_ascii=False).encode("utf-8")
            return self._reply(200, body, "application/json; charset=utf-8")

        # Flux temps reel : meme donnees, poussees des qu'elles arrivent.
        if path == "/api/stream":
            if not self._admin_authorized():
                return self._reply(403, b'{"error":"login required"}', "application/json")
            return self._stream()

        # Direct MJPEG continu d'une session (admin uniquement).
        if path.startswith("/api/live/") and path.endswith(".mjpg"):
            if not self._admin_authorized():
                return self._reply(403, b"access denied")
            sid = path[len("/api/live/"):-len(".mjpg")]
            if not sid or "/" in sid or "\\" in sid or sid in (".", ".."):
                return self._reply(404, b"not found")
            return self._serve_live(sid)

        # Photos enregistrees : accessibles a l'admin uniquement.
        if path.startswith("/api/media/"):
            if not self._admin_authorized():
                return self._reply(403, b"access denied")
            name = path[len("/api/media/"):]
            if not name or "/" in name or "\\" in name or name in (".", ".."):
                return self._reply(404, b"not found")
            target = (CAPTURE_DIR / name).resolve()
            if CAPTURE_DIR not in target.parents or not target.is_file():
                return self._reply(404, b"not found")
            return self._reply(200, target.read_bytes(), "image/jpeg")

        # Videos enregistrees : accessibles a l'admin uniquement.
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

        # Archive ZIP de toutes les captures d'une session (admin uniquement).
        if path.startswith("/api/session/") and path.endswith("/captures.zip"):
            if not self._admin_authorized():
                return self._reply(403, b'{"error":"login required"}', "application/json")
            raw_sid = path[len("/api/session/"):-len("/captures.zip")]
            safe_sid = safe_session_id(raw_sid)
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
                for image in sorted(CAPTURE_DIR.glob(safe_sid + "_*.jpg")):
                    archive.write(image, arcname=image.name)
            return self._reply(
                200, buffer.getvalue(), "application/zip",
                {"Content-Disposition": 'attachment; filename="captures_' + safe_sid + '.zip"'}
            )

        # Pages HTML : tout est dans index.html, la vue est choisie cote client
        # selon l'URL. Les controles d'acces restent cote serveur.
        is_admin = path in ("/admin", "/admin.html")
        is_login = path in ("/login", "/login.html")
        if is_admin:
            if not self._admin_authorized():
                return self._admin_denied()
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
                f"labkey={ACCESS_KEY}; HttpOnly; SameSite=Lax; Path=/"
            )
        headers = {"Set-Cookie": set_cookies} if set_cookies else {}
        return self._reply(200, target.read_bytes(), ctype, headers)

    def log_message(self, fmt, *args):
        # On garde la console propre ; tout est dans events.jsonl.
        pass


# ---------------------------------------------------------------------------
# Utilitaires PDF (fusion de jpg_to_pdf.py et make_pdf.py)
# ---------------------------------------------------------------------------

PAGE_W, PAGE_H = 595, 842


def jpeg_size(data: bytes) -> tuple[int, int]:
    """Lit les dimensions d'un JPEG en parcourant ses marqueurs SOF."""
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
    """Retourne les 3 objets PDF d'une page : /Page, image, contenu."""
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
    """Ecrit les objets PDF avec leur table xref."""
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
    """Construit un PDF dont les pages sont les JPEG, dans l'ordre fourni."""
    objects: list[bytes | None] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        None,  # objet 2 : /Pages, remplace apres la boucle
    ]
    kids: list[bytes] = []
    next_num = 3

    for jpeg, width, height in entries:
        page_num, img_num, content_num = next_num, next_num + 1, next_num + 2
        next_num += 3
        kids.append(f"{page_num} 0 R".encode())
        objects.extend(
            page_objects(jpeg, width, height, page_num, img_num, content_num)
        )

    objects[1] = (
        b"<< /Type /Pages /Kids [" + b" ".join(kids) + b"] /Count " +
        str(len(entries)).encode() + b" >>"
    )
    return serialize_pdf(objects)


def build_pdfs() -> None:
    """Genere im1.pdf, im2.pdf et documents.pdf (im2 puis im1)."""
    here = ROOT
    images = {}
    for stem in ("im1", "im2"):
        jpeg = (here / f"{stem}.jpeg").read_bytes()
        width, height = jpeg_size(jpeg)
        images[stem] = (jpeg, width, height)
        pdf = build_pdf([images[stem]])
        (here / f"{stem}.pdf").write_bytes(pdf)
        print(f"{stem}.pdf : {width}x{height} -> {len(pdf)} octets")

    combined = build_pdf([images["im2"], images["im1"]])
    (here / "documents.pdf").write_bytes(combined)
    print(f"documents.pdf : 2 pages (im2 puis im1) -> {len(combined)} octets")


def make_demo_pdf() -> None:
    """Genere un document.pdf de demonstration (sans dependance)."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]

    content = (
        b"BT /F1 20 Tf 70 760 Td (Plan d'action - Equipe Blue) Tj "
        b"0 -34 Td /F1 12 Tf (Document de demonstration - exercice Red Team / Blue Team) Tj "
        b"0 -24 Td (Rien de confidentiel ici : c'est un faux document pour le lab.) Tj ET"
    )
    objects.append(
        b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" + content + b"\nendstream"
    )
    (ROOT / "document.pdf").write_bytes(serialize_pdf(objects))
    print("document.pdf genere")


class QuietServer(ThreadingHTTPServer):
    """Ignore les deconnexions clients (SSE, onglets fermes) dans les logs."""

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError,
                            BrokenPipeError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--host", default="0.0.0.0",
                        help="0.0.0.0 = accessible sur le LAN du lab")
    parser.add_argument("--cert", help="certificat PEM pour HTTPS")
    parser.add_argument("--key", help="cle privee PEM pour HTTPS")
    parser.add_argument("--build-pdfs", action="store_true",
                        help="genere im1.pdf, im2.pdf et documents.pdf puis quitte")
    parser.add_argument("--make-demo-pdf", action="store_true",
                        help="genere document.pdf puis quitte")
    args = parser.parse_args()

    if args.build_pdfs:
        build_pdfs()
        return
    if args.make_demo_pdf:
        make_demo_pdf()
        return

    httpd = QuietServer((args.host, args.port), Handler)

    scheme = "http"
    if args.cert and args.key:
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert, args.key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"

    display_host = "localhost" if args.host == "0.0.0.0" else args.host
    print(f"Portail : {scheme}://{display_host}:{args.port}/")
    print(f"Jeton   : {ACCESS_KEY}")
    print(f"Lien    : {scheme}://{display_host}:{args.port}/?key={ACCESS_KEY}")
    print(f"Journal : {LOG_FILE}")
    print(f"Photos  : {CAPTURE_DIR}")
    print(f"Admin   : {scheme}://{display_host}:{args.port}/login.html?key={ACCESS_KEY}")
    print(f"         identifiant={ADMIN_USER} mot_de_passe={ADMIN_PASSWORD}")
    print("Ctrl+C pour arreter.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nArret.")
        httpd.server_close()


if __name__ == "__main__":
    main()
