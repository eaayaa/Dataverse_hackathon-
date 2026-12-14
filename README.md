# Équipe keycare — Chronique de confiance

## Démarrer, arrêter, repartir de zéro

```bash
docker compose build --pull=false
docker compose up -d --pull never      # API : http://localhost:19443  ·  Grafana : http://localhost:19300 (Synthèse du jury)
docker compose down                    # arrêter (les données restent)
docker compose down -v                 # tout effacer
```

Aucune intervention manuelle n'est requise au démarrage : `hot` applique automatiquement les migrations `001_socle.sql` et `002_keycare.sql`, `storage-init` initialise les buckets MinIO (versioning sur `warm-n1`, Object Lock `COMPLIANCE` sur `cold-n2` et `cold-n3`), et l'API démarre ses tâches de fond (réplication, vérification d'intégrité, décroissance PoW et écriture des rejets).

## Notre architecture

1. **Ingestion (`POST /ingest/batch`)** : exécute strictement les 7 contrôles dans l'ordre (`structure` → `pow` adaptatif sur fenêtre glissante de 1 s → `hash` → `key` → `signature` → `clock` → `replay`). Tout rejet laisse uniquement une preuve minimale pseudonymisée dans `rejections`, sans aucune écriture dans `events`, `custody` ni MinIO.
2. **Nettoyage et stockage Hot** : les champs identifiants (`src_ip`, `dst_ip`, `subject_id`, `actor`) sont pseudonymisés via HMAC-SHA256 (`HK_HMAC_KEY`), les secrets de `free_text` (`Bearer`, JWT, mots de passe, cookies, clés API, clés privées) sont masqués avant tout stockage, les événements sont insérés en masse par `COPY` dans TimescaleDB (`events`, rétention 24 h), et le maillon `custody` est chaîné de manière sérialisée (`custody_lock`).
3. **Réplication asynchrone et résiliente (`N1`, `N2`, `N3`)** : l'API répond `202` après validation complète et enregistrement en file d'écriture chaude ; 12 workers répliquent l'objet nettoyé/chiffré (`batches/<batch_id>.json`) et son manifeste Merkle (`manifests/<batch_id>.json`) vers `warm-n1`, `cold-n2` et `cold-n3`. En cas de panne d'un nœud (ex. `cold-n2`), l'objet est persisté dans `replication_outbox` et rattrapé automatiquement au retour du nœud.
4. **Intégrité et auto-réparation** : toutes les `<= 4` s, `IntegrityVerifier` contrôle les chaînes `custody` et `audit_log`, détecte toute altération sur `warm-n1` (index ETag + relecture SHA-256 contre `custody`/N2, jamais N1), journalise l'incident et restaure automatiquement l'objet sain depuis `cold-n2` (ou `cold-n3`).
5. **Forensique et crypto-effacement** : `GET /forensics/search` impose `X-HK-Role: investigator`, `X-HK-Case-ID` et `X-HK-Reason` (20–300 caractères), bloque les exports massifs, fournit la preuve Merkle et la chaîne de garde, et ne déchiffre le contenu qu'avec les deux approbations `X-HK-Approval-A` et `X-HK-Approval-B`. `POST /privacy/erase/{subject_id}` détruit la DEK dans `subject_keys` et purge `content_masked` en base chaude sans altérer les archives WORM ni les chaînes de preuve.

## Nos choix de vie privée

- **Champs pseudonymisés** : `src_ip`, `dst_ip`, `subject_id`, `actor` et l'expéditeur des rejets (`source_module|ip`) sont transformés par `HMAC-SHA256(HK_HMAC_KEY, ...)` tronqué à 16 caractères hexadécimaux. Aucune donnée personnelle n'apparaît en clair dans `events`, `rejections`, `audit_log`, MinIO ni les logs applicatifs.
- **Détection de secrets** : expressions régulières ordonnées couvrant clés privées PEM, jetons `Bearer`/JWT, cookies de session, mots de passe (`password`, `pwd`, URL `user:pass@`), clés d'API (`api_key`, `AKIA...`, `sk_...`) et marqueurs de fuite, avec remplacement par `[REDACTED:<kind>]`.
- **Chiffrement par sujet et crypto-effacement** : chaque sujet dispose d'une clé de données AES-256-GCM (`DEK`) stockée chiffrée (`wrapped_key`) par une KEK dérivée de `HK_MASTER_KEY` dans `subject_keys`. Les données personnelles de chaque événement archivé sont scellées avec la `DEK` du sujet (`log_id` en AAD). L'effacement met `wrapped_key` à `NULL` tout en préservant l'intégrité WORM, Merkle et `custody`.
- **Limite d'export forensique** : maximum 100 résultats par page, `offset < 500`, refus explicite des paramètres `export=true`/`all=true` (`403`) et quota glissant de 1 000 événements par 60 secondes (`429`).

## Nos choix techniques

- **Écriture Hot par `COPY` + réplication asynchrone** : découpler l'ingestion Hot (`COPY` + `custody` groupé) des appels HTTP S3 vers MinIO permet d'absorber 15 000 événements/s sans bloquer sur le stockage objet tout en tolérant l'arrêt complet d'un nœud MinIO sans erreur `5xx` (alternative écartée : écriture MinIO synchrone dans `/ingest/batch`, trop lente et fragile en cas de panne N2).
- **Outbox durable conditionnel (`replication_outbox`)** : à débit nominal, la réplication passe par mémoire sans surcharger PostgreSQL ; la persistance en table `replication_outbox` n'est écrite qu'en cas d'échec d'un nœud, évitant l'amplification WAL tout en garantissant zéro perte lors d'une panne prolongée.
- **Validation structurelle directe et cache de clés/pseudonymes** : vérification stricte des schémas JSON en Python pur avec cache des clés ECDSA décodées et des pseudonymes HMAC (alternative écartée : instantiation Pydantic/jsonschema de 500 objets par requête, trop coûteuse en CPU dans la limite de 1,5 vCPU).

## Limites connues

- L'API fonctionne sur un processus Uvicorn unique : le verrou mémoire `custody_lock` et la fenêtre glissante PoW reposent sur ce mono-processus (l'ajout de workers multiples nécessiterait un verrou distribué/SQL `ADVISORY LOCK` et un compteur partagé).
- La relecture SHA-256 périodique vérifie à chaque passage les lots jamais vérifiés, les plus récents et un lot rotatif des plus anciens, complétée par un balayage ETag complet sur N1 ; sur plusieurs centaines de milliers d'objets, `list_objects` sur N1 peut allonger le passage de vérification.

## Outils d'assistance et licences

- **Assistants utilisés** : assistance IA générative utilisée pour la conception de l'architecture, l'implémentation de l'API FastAPI/tests et la rédaction documentaire, avec revue et vérification par l'équipe.
- **Bibliothèques et licences** : uniquement les bibliothèques du socle fournies dans `vendor/wheels/` (`fastapi` MIT, `uvicorn` BSD-3-Clause, `psycopg`/`psycopg-pool` LGPL-3.0, `minio` Apache-2.0, `cryptography` Apache-2.0/BSD-3-Clause, `prometheus-client` Apache-2.0) et les images Docker officielles du kit (`IMAGE_LICENSES.txt`).
