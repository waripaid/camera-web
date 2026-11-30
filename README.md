# Athéna — portail de simulation et centre de supervision

Athéna est une solution de démonstration **100 % locale** pour un exercice Red
Team / Blue Team. Le portail présente deux documents PDF et conditionne leur
ouverture/téléchargement à trois vérifications : **caméra**, **localisation** et
**contrôle anti-robot**.

**Aucun écran de consentement ni case à cocher** : l'environnement est strictement
local (`127.0.0.1`, aucun tunnel). Seules les invites natives du navigateur sont
utilisées. Tant qu'une autorisation n'est pas acceptée, l'étape suivante n'est
pas affichée ; un refus est journalisé et le bouton **Réessayer** permet de
retenter. Les captures et la vidéo ne démarrent qu'après acceptation de la
caméra dans l'invite native.

## ⚠️ Cadre obligatoire

- **Lab uniquement** : réseau isolé, participants majeurs informés.
- **Permissions natives** : la caméra et la position sont accordées dans les
  fenêtres du navigateur, jamais silencieusement. Aucun second écran n'est ajouté
  en local ; l'administration et le rapport indiquent « Consentement : non requis
  (mode local) ».
- **Durée de conservation** : à limiter à la séance. Supprimer `events.jsonl`,
  `captures/` et `videos/` après le debrief.
- **Lien éphémère** : à couper après la notation.
- **Debrief obligatoire** à la fin : expliquer le mécanisme aux participants.

## Fichiers

| Fichier | Rôle |
|---|---|
| `index.html` | Unique fichier HTML : portail, connexion et tableau de bord (3 vues) |
| `im1.jpeg`, `im2.jpeg` | Images sources |
| `im1.pdf`, `im2.pdf` | Documents générés depuis les images (`python server.py --build-pdfs`) |
| `documents.pdf` | Les deux pages réunies : **im2 puis im1** |
| `server.py` | Unique fichier Python : serveur, API, géo-enrichissement et utilitaires PDF |
| `captures/` | Photos JPEG reçues (servies uniquement à l'admin) |
| `videos/` | Enregistrements WebM reçus par morceaux (admin uniquement) |
| `events.jsonl` | Journal des événements (créé automatiquement) |

Aucun tunnel ni exposition distante n'est utilisé : le serveur écoute sur
`127.0.0.1`. Les pages `/login.html` et `/admin.html` sont des routes virtuelles :
le serveur renvoie `index.html`, qui affiche la vue correspondante. L'accès à
`/admin.html` nécessite toujours une session admin ; sans session, redirection
vers la connexion.

## Déroulé

1. **Mode local** : aucun écran de consentement, aucune case à cocher. Le
   parcours démarre directement à l'ouverture du portail.
2. **Caméra** : popup du visiteur réduite au bouton **Autoriser** (aucun texte,
   aucun bouton « Refuser » en local), suivie de l'invite native du navigateur.
   Dès l'autorisation, une photo JPEG est envoyée **chaque seconde** à
   `POST /api/capture` et un enregistrement **WebM** démarre (morceaux de 5 s
   envoyés à `POST /api/video/chunk`). **Réessayer** apparaît seulement après un
   échec.
3. **Localisation** : popup identique (**Autoriser**, puis **Réessayer** en cas
   d'échec), suivie de l'invite native. La latitude, la longitude et la précision
   sont envoyées à `POST /api/geo` avec `enableHighAccuracy: true`. Le serveur
   enrichit ensuite la position via **Nominatim** ( pays, ville, commune,
   quartier, code postal, voie et lieux proches : pharmacie, grand magasin,
   centre commercial, boulangerie, restaurant, banque, poste, école…).
   `LAB_GEO_LOOKUP=0` désactive cet enrichissement.
4. **Anti-robot** : deux puzzles séquentiels **tirés au sort à chaque session**
   (curseur jusqu'à une valeur aléatoire entre 65 et 100, puis trois pommes
   distinctes parmi 1 à 9 dans un ordre aléatoire). Le tirage est journalisé
   (`puzzle_generated`). Aucune étape suivante n'est affichée tant que
   l'autorisation en cours n'a pas été acceptée : une demande admin de
   localisation reçue avant l'acceptation de la caméra est mise en attente.
5. **Attente d'1 minute** avec compte à rebours, puis levée de l'accès.
   La capture et la vidéo s'arrêtent à la fin de la vérification ; seul le
   fichier vidéo est finalisé (`video_saved`). Aucun son n'est enregistré.

En parallèle des captures archivées, le visiteur envoie des images JPEG
**~8 fois par seconde** à `POST /api/live/frame`. Elles restent **en mémoire**
(jamais écrites sur disque, jamais journalisées) et alimentent le **direct MJPEG**
de l'administration, exactement comme un flux de caméra de surveillance.

Les flux photo, vidéo et direct restent actifs pendant la géolocalisation,
l'anti-robot et toute la vérification. Les commandes admin (« Demander caméra »,
« Demander localisation », « Demander son ») ouvrent la popup correspondante
côté visiteur, elle aussi limitée à **Autoriser** (et **Réessayer** après un
échec), sans bouton « Refuser » ni texte ; le microphone est uniquement demandé
et journalisé, jamais enregistré. Un refus décidé dans l'invite native du
navigateur reste journalisé (`camera_denied`, `geo_denied`, `mic_denied`) et
**Réessayer** permet de retenter. L'administration et le rapport indiquent
« Consentement : non requis (mode local) ».

`documents.pdf` est affiché en plein écran en arrière-plan via un iframe
`type="application/pdf"` : c'est le lecteur intégré du navigateur. Le document
contient deux pages : page 1 = im2, page 2 = im1. Il est régénéré par
`python server.py --build-pdfs`. Le document de démonstration `document.pdf`
est régénéré par `python server.py --make-demo-pdf`.

## Lancement local

```powershell
cd C:\Users\PC\programmation\camera-web
$env:LAB_KEY = '<cle-aleatoire-longue>'
$env:ADMIN_USER = 'admin'
$env:ADMIN_PASSWORD = '<mot-de-passe-aleatoire-long>'
python server.py --host 127.0.0.1 --port 8000
```

| Vue | URL |
|---|---|
| Portail visiteur | `http://127.0.0.1:8000/?key=<cle-aleatoire-longue>` |
| Connexion admin | `http://127.0.0.1:8000/login.html?key=<cle-aleatoire-longue>` |
| Administration | `http://127.0.0.1:8000/admin.html?key=<cle-aleatoire-longue>` |

Sans le jeton `key`, toute requête renvoie 403. Le serveur n'écoute que sur
l'interface locale : rien n'est accessible depuis un autre appareil.

## Maintien en éveil (plan gratuit Render)

Render met le service en veille après une période d'inactivité. Le script
`keep_alive.ps1` effectue un simple ping HTTP et peut être planifié toutes les
5 minutes depuis Windows :

```powershell
cd C:\Users\PC\programmation\camera-web
$env:PORTAL_URL = 'https://documents-uba.onrender.com/?key=<cle-aleatoire-longue>'
.\keep_alive.ps1                 # test immédiat
.\keep_alive.ps1 -InstallTask    # installe la tâche planifiée
.\keep_alive.ps1 -UninstallTask  # retire la tâche
```

La clé n'est jamais écrite dans le dépôt : elle est passée à l'installation et
restée uniquement dans la définition de la tâche planifiée locale. Le fichier
`keep-alive.log` ne contient que la date et le statut HTTP ; il est ignoré par
Git. Ce ping ne crée pas d'événement visiteur.

Note : ce maintien en éveil concerne le service web. Il n'empêche pas
l'expiration du plan gratuit PostgreSQL.

## API

| Route | Accès | Rôle |
|---|---|---|
| `POST /api/log` | jeton `key` | Événements, états et infos appareil |
| `POST /api/capture` | jeton `key` | Photo JPEG base64, écrite dans `captures/` |
| `POST /api/geo` | jeton `key` | `lat`, `lon`, `accuracy` |
| `POST /api/video/start` | jeton `key` | Crée le fichier WebM de la session |
| `POST /api/video/chunk` | jeton `key` | Ajoute un morceau WebM (`?sid=…`) |
| `POST /api/video/finish` | jeton `key` | Journalise `video_saved` (durée, octets) |
| `POST /api/live/frame` | jeton `key` | Image JPEG du direct (mémoire uniquement) |
| `GET /api/live/<id>.mjpg` | session admin | Flux MJPEG continu (`multipart/x-mixed-replace`) |
| `GET /api/commands` | jeton `key` | Récupère les commandes admin en attente |
| `POST /api/admin/login` | jeton `key` | Session admin (cookie HttpOnly, 1 h) |
| `POST /api/admin/command` | session admin | Envoie `camera`, `geo` ou `audio` au visiteur |
| `GET /api/events` | session admin | Journal complet en JSON |
| `GET /api/stream` | session admin | Flux SSE temps réel |
| `GET /api/media/<fichier>` | session admin | Photo enregistrée |
| `GET /api/video/<fichier>` | session admin | Vidéo WebM (lecture avec `Range`, code 206) |
| `GET /api/session/<id>/captures.zip` | session admin | Toutes les captures d'une session |
| `GET /api/admin/osint/ip?ip=…` | session admin | Géolocalisation IP (cache 24 h, sources publiques) |
| `POST /api/admin/osint/domain` | session admin | RDAP, DNS over HTTPS et sous-domaines certifiés |
| `POST /api/admin/osint/email` | session admin | Syntaxe, fournisseur, MX et domaine jetable |
| `POST /api/admin/osint/phone` | session admin | Validation/formatage international (libphonenumber) |
| `POST /api/admin/osint/exif` | session admin | Métadonnées EXIF des captures enregistrées |
| `POST /api/admin/osint/store` | session admin | Dossiers, preuves, chronologie, graphes d'enquête et historique |
| `GET /api/admin/osint/media?id=…` | session admin | Fichier joint à un dossier d'enquête |

### Périmètre OSINT

L'espace admin fournit une plateforme d'investigation **technique** : domaines
(RDAP/DNS/certificats), réputation géographique des IP, validation technique
e-mail/téléphone, EXIF des photos collectées, dossiers d'enquête avec preuves,
chronologie et graphes d'enquête personnalisés. L'éditeur de graphe permet de
placer un nœud au clic, de le déplacer, de créer des liens en deux clics, de
zoomer/déplacer la vue, d'appliquer une disposition en grille ou circulaire et
d'exporter le résultat en SVG. Historique, export JSON et rapport imprimable
(PDF via le navigateur) complètent l'ensemble. Les résultats sont mis en cache
24 h et aucune requête n'est envoyée directement au site analysé.

La plateforme ne réalise pas de profilage de particuliers (recherche de profils
sociaux à partir d'un nom, d'un e-mail ou d'un numéro, anciennes identités,
photos de profil), ne scanne pas des systèmes tiers et n'accède pas à des bases
de fuites ou au dark web.

Le journal brut (`/events.jsonl`), `captures/`, `videos/` et les fichiers
`.py`, `.pyc`, `.exe` ne sont **jamais** servis aux visiteurs : ils renvoient
403. Les routes vidéo admin gèrent les requêtes `Range` pour le lecteur intégré.

## Journal

`events.jsonl` contient une ligne par événement, notamment :
`page_opened`, `device_info`, `camera_granted`, `camera_denied`, `geo_granted`,
`geo_denied`, `photo_captured`, `photo_failed`, `geo_captured`, `geo_failed`,
`geo_enriched`, `video_started`, `video_saved`, `video_failed`,
`puzzle_generated`, `puzzle_1_solved`,
`puzzle_2_solved`, `captcha_passed`, `verification_started`,
`verification_finished`, `download_unlocked`, `admin_command_sent`,
`admin_command_delivered`, `mic_granted`.

L'événement `device_info` enregistre des données **passives** : `userAgent`,
`browser`, `os`, `platform`, `language`, `timezone`, `screen`, `cores`,
`memory`, `dpr`, `touch`, `vendor`, ainsi que l'IP vue par le serveur.
L'événement `geo_enriched` contient `country`, `countryCode`, `region`,
`department`, `city`, `commune`, `district`, `postcode`, `road`, `displayName`
et `pois` (JSON des lieux proches avec distance en mètres).

## Page admin

Identifiants : définis uniquement par `ADMIN_USER` et `ADMIN_PASSWORD` dans
l'environnement (jamais de valeur par défaut ni de secret dans le dépôt). La
page de connexion reprend l'identité Athéna : thème sombre, accents verts et
mise en page en deux panneaux.

- Le jeton `key=...` ouvre le portail et la page de connexion ; les données
  exigent une session admin (`/api/events`, `/api/stream`, `/admin.html`).
- Mise à jour **en temps réel** via `EventSource` (`/api/stream`) : photos,
  positions et événements apparaissent dès qu'ils arrivent. Le bouton
  « Rafraîchir » reste disponible.
- **10 indicateurs** en haut de page, puis une **liste des sessions** sur le
  côté : elle se replie avec « ☰ Sessions » ou le ✕ de l'en-tête, et son état
  est mémorisé localement. La recherche filtre par ID/IP/événement. Les
  sessions actives sont affichées en premier.
- La fiche de session contient le statut, l'IP, les dates, la durée, le résumé
  des autorisations, les **informations appareil** enrichies, la
  **localisation déduite** avec ses lieux proches (lien **Google Maps**), la
  vidéo enregistrée et la timeline complète.
- Les boutons **Demander caméra / localisation / son** envoient une commande au
  visiteur et journalisent `admin_command_sent` puis `admin_command_delivered`.
- Le bouton « ▶ Voir en direct » ouvre une **vue plein écran en flux continu**
  (`GET /api/live/<id>.mjpg`) : les images défilent en direct comme sur une
  caméra de surveillance, sans rafraîchissement manuel ni clic. Le badge
  « ● En direct » reste actif tant que la vérification n'est pas terminée.
  À la fin, la vue bascule automatiquement sur la dernière photo archivée.
  Si le flux continu est indisponible, la dernière photo sert de repli.
- Les captures sont ordonnées chronologiquement. Chaque miniature peut être
  téléchargée séparément (⬇), la visionneuse agrandie propose aussi son bouton
  de téléchargement, et « ⬇ Tout télécharger » fournit un ZIP de la session.
- Le bouton **📄 Rapport** ouvre d'abord un **aperçu** en page : le
  téléchargement n'a lieu que si l'administrateur clique sur
  « ⬇ Télécharger » (ou « 🖨 Imprimer / PDF »). Aucun fichier n'est créé à
  l'ouverture du rapport.
- Le rapport contient **toutes les données de la session** : identifiant, IP,
  période et durée, consentement (non requis en local), états caméra / localisation / micro /
  anti-robot / vérification / accès aux documents avec horodatage, demandes
  envoyées par l'administrateur, informations de l'appareil (navigateur,
  système, agent utilisateur, plateforme, fabricant, langue, fuseau, écran,
  cœurs CPU, mémoire, densité, tactile), localisation déduite et lieux à
  proximité, lien Google Maps pour chaque position, vidéo (métadonnées, lien
  et lecteur), captures intégrées et chronologie complète.
- Aucun son n'est enregistré ni transmis.

## Debrief — points à expliquer

1. Le navigateur **affiche toujours** une fenêtre de permission : activer la
   caméra ou la position silencieusement est impossible.
2. **Une permission navigateur reste une autorisation explicite** affichée par
   le navigateur : en local, aucun second écran n'est ajouté. Les photos, la
   vidéo et la position ne sont collectées qu'après acceptation dans l'invite
   native ; les refus sont journalisés.
3. Vérifier les permissions accordées : `chrome://settings/content/camera` et
   `chrome://settings/content/location`, puis révoquer les entrées inconnues.
4. Une case "je ne suis pas un robot" **légitime ne demande jamais la caméra**
   ni plusieurs photos du visage.
5. Les infos sur l'appareil (user-agent, écran, langue, fuseau…) sont lisibles
   **sans aucune permission** : c'est le vrai risque passif.
6. Supprimer `events.jsonl`, `captures/` et `videos/` à la fin de la séance.
