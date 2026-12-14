# Preuves — équipe keycare

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

## Partie 1 — Démarrer le socle

- [x] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
  - Preuve : `docker compose -f docker-compose.yml ps` -> 11 services permanents `Up` (`api` et `cadvisor` `(healthy)`, `hot` `(healthy)`, `warm-n1`, `cold-n2`, `cold-n3`, `prometheus`, `grafana`, `node-exporter`, `postgres-exporter`, `blackbox`) après exécution de `storage-init` (12 services au total dans `docker-compose.yml`).
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
  - Preuve : `GET http://localhost:19443/health` -> HTTP `200` `{"status":"healthy","dependencies":{"hot":{"status":"healthy","latency_ms":0.52},"n1":{"status":"healthy","latency_ms":3.39},"n2":{"status":"healthy","latency_ms":3.33},"n3":{"status":"healthy","latency_ms":3.32}}}`.
- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
  - Preuve : `GET http://localhost:19300/d/hk2026-jury-synthese` sans authentification -> HTTP `200` (`55445` octets).
- [x] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
  - Preuve : `GET http://localhost:19300/api/search?type=dash-db` -> HTTP `200` listant `hk2026-jury-synthese`, `hk2026-war-room`, `hk2026-jury-a`, `hk2026-jury-b`, `hk2026-jury-c`, `hk2026-jury-d`, `hk2026-jury-f`, `hk2026-jury-g`.
- [x] les tests de `api/tests` passent
  - Preuve : exécution dans `hk2026-keycare/api:local` -> `ALL 10 TESTS PASSED` (`test_api_components.py` 5/5 + `test_hklib.py` 5/5 sur les vecteurs `KIT/test-vectors`).
- [x] un lot du générateur arrive sur `/ingest/batch`
  - Preuve : envois `hk2026_generator.py` vers `http://localhost:19443/ingest/batch` acceptés en HTTP `202`.
- [x] chaque membre de l'équipe sait réinitialiser la plateforme
  - Preuve : commandes documentées dans `README.md` (`docker compose down -v` puis `docker compose build --pull=false && docker compose up -d --pull never`), testées lors de la réinitialisation complète avant essais.

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)
  - Preuve : `validate.py --base-url http://localhost:19443` (`PASS`) et rafale normale (`450/450` lots HTTP `202`).
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu
  - Preuve : corpus `01..08` vérifié de bout en bout (exit `0`) et `validate.py --base-url http://localhost:19443` (`11/11 PASS`).
- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
  - Preuve : vérification ordonnée des 7 contrôles (`structure -> pow -> hash -> key -> signature -> clock -> replay`) sur lots multi-défauts -> exit `0`.
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`
  - Preuve : vérification e2e -> HTTP `403` et `hk_db_rejections_total{cause="key",server="hot:5432"} 1`.
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
  - Preuve : `hk_db_rejections_total{cause="replay",server="hot:5432"} 1` (HTTP `409`) et `hk_db_rejections_total{cause="clock",server="hot:5432"} 1` (HTTP `422`).
- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
  - Preuve : contrôle DB + Prometheus : `hk_db_rows_events_hot = 366050 == hk_db_rows_events_in_custody = 366050`, `custody_rows = 737` (`n1=n2=n3=1474` objets = `737` lots + `737` manifestes), et `hk_db_rows_rejections = 199 == sum(hk_db_rejections_total)`.
- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
  - Preuve : rafale `ddos` en `diff=6` (`300` lots / `5.995 s` ~ `25 000 evt/s`) -> `106` HTTP `202` et `194` HTTP `429` (`cause="pow"`), puis retour de `hk_pow_difficulty` à `6.0` sous `3 s` ; rafale suivante en `diff=8` (`21 779 evt/s`) -> `176/176` HTTP `202`.
- [x] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
  - Preuve : métriques vérifiées sur `/metrics` et requêtées via le proxy Prometheus de Grafana (`A` `19/23`, `B` `14/18`, `D` `10/13`).
- [ ] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple
  - Constat réel (non coché) : sous Docker Desktop macOS, `cAdvisor` n'expose pas les labels `container_label_com_docker_compose_project`/`service` (4 panneaux CPU/mémoire/réseau vides dans `A` et `B`) ; de plus dans le dashboard jury officiel `D` (non modifiable), la requête `abs(sum(hk_rejections_total) - hk_db_rows_rejections)` renvoie vide en PromQL car `hk_db_rows_rejections` porte les labels `job`/`instance`/`server="hot:5432"` incompatibles avec `sum(...)`.

## Partie 3 — Nettoyer, ranger, prouver

- [x] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
  - Preuve : `SELECT ... FROM events LIMIT 2` -> `src_ip_pseudo`, `dst_ip_pseudo`, `subject_pseudo`, `actor_pseudo` tous hachés en hex 16 car. (`a9b83c29908a306b`, etc.) ; scan de `docker compose logs` -> `0` match pour IP privées, `user_<id>` ou clés.
- [x] aucun secret des lots de test ne se retrouve en clair, nulle part
  - Preuve : `hk_db_secret_scan_suspects{server="hot:5432"} 0` et scan complet `docker compose logs` -> `0` match pour `HKDEV`, `hkdev_`, `Bearer `, `eyJ...` ou `BEGIN .*PRIVATE KEY`.
- [x] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
  - Preuve : `custody_rows = 737`, `events_rows = 366050 == events_in_custody`, `GET /storage/status` -> `n1: 1474, n2: 1474, n3: 1474` objets, `hk_replication_lag_seconds = 4.44 s` juste après le test 15k evt/s (puis `0.0 s`).
- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
  - Preuve : `test_hklib.py` passe sur les vecteurs officiels et `POST /integrity/verify` -> HTTP `200` `{"objects_verified":737,"incidents_detected":0,"chains":{"custody":true,"audit":true}}`.
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
  - Preuve : après `450` lots envoyés par 12 workers, requête SQL `LAG(current_hash) OVER (ORDER BY seq)` -> `custody_rows=737`, `distinct_prev=737`, `mismatches=0`.
- [x] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
  - Preuve : essai e2e sur les buckets `cold-n2` et `cold-n3` configurés en Object Lock `COMPLIANCE` -> suppression/écrasement refusé.
- [x] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
  - Preuve : `GET /storage/status` -> HTTP `200` conforme au schéma (`n1=n2=n3=1474`), et `war-room.json` -> `18/18` requêtes PromQL non vides.
- [x] tableau de bord G : « secrets suspects restés en clair » reste à 0
  - Preuve : `hk_db_secret_scan_suspects{server="hot:5432"} 0`.

## Partie 4 — Détecter et réparer

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s
  - Preuve : épreuve C e2e (altération lot + manifeste N1) -> incident détecté en `< 15 s`, `hk_db_incidents_total{status="restored"} 1`, `hk_integrity_incidents_total 1.0`.
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
  - Preuve : restauration automatique depuis `cold-n2`, audit `hk_db_audit_total{action="integrity_incident",result="failed"} 1` puis `{action="restore",result="success"} 1` ; `POST /integrity/verify` -> `incidents_detected=0`.
- [x] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
  - Preuve : arrêt `cold-n2` (`test_epreuve_f.py`) -> écritures HTTP `202` sans `5xx`, `n2.healthy=false`, requête `F-perte-archive.json` (`1 - min_over_time(hk_storage_healthy{node="n2"}[1h])`) alimentée.
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
  - Preuve : redémarrage `cold-n2` (`test_epreuve_f.py`) -> réplication rattrapée depuis l'outbox en `< 2 min`, parité finale `n1=n2=n3=1474`.
- [x] âge de la dernière vérification sous 15 s
  - Preuve : mesure live sur `/metrics` : `time.time() - hk_integrity_last_verification_timestamp = 1.116 s` (`< 15 s`, cycle `<= 4 s`, `276` cycles exécutés).
- [x] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais
  - Preuve : évaluation via proxy Grafana -> `C-pirate-silencieux.json` (`13/13` requêtes non vides) et `F-perte-archive.json` (`15/15` requêtes non vides).

## Partie 5 — Enquêter sans surveiller

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit
  - Preuve : vérification e2e sur `GET /forensics/search` -> HTTP `403` et `hk_db_audit_total{action="forensic_denied",result="denied"} 2`.
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
  - Preuve : `X-HK-Role: investigator`, `X-HK-Case-ID`, `X-HK-Reason` -> résultat masqué + preuve Merkle + chaîne `custody`, `hk_db_audit_total{action="forensic_search",result="allowed"} 3`.
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
  - Preuve : vérification e2e (`X-HK-Approval-A` seule vs `X-HK-Approval-A` + `X-HK-Approval-B`).
- [x] export massif refusé
  - Preuve : vérification e2e -> refus HTTP `403` et `hk_db_audit_total{action="export",result="denied"} 1`.
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
  - Preuve : vérification e2e après `POST /privacy/erase/{subject_id}` + `POST /integrity/verify` -> `chains={"custody":true,"audit":true}` sur `737` objets.
- [x] l'effacement exige les deux approbations et laisse une preuve consultable
  - Preuve : `hk_db_audit_total{action="erase",result="denied"} 1` (1 approbation) et `{action="erase",result="success"} 1` (2 approbations).
- [x] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
  - Preuve : `POST /integrity/verify` -> `chains.audit=true` (`audit_rows=10`), `hk_chain_valid{chain="audit"} 1.0`, `war-room.json` `18/18` non vides.
- [x] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés
  - Preuve : `G-piege-ethique.json` `12/14` non vides au repos (les 2 courbes `[10s] > 0` s'animent lors des requêtes), métriques `hk_db_audit_total` et `hk_chain_valid` vérifiées.

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
  - Constat réel (non coché) : palier mesuré sur `14,989 s` à `15 010,9 évts/s` (12 workers, `450/450` lots HTTP `202`, `0` erreur `500`, `0` lot perdu) avec latence client `p50=23,13 ms`, `p95=122,43 ms`, `p99=190,15 ms` et côté serveur `87,3%` (`397/455`) des requêtes `<= 50 ms` (`p99` serveur dans la tranche `100–150 ms`) sous le plafond `1,5 vCPU` sur Docker Desktop macOS ; durée `60 s` et `p99 <= 50 ms` non atteints dans cet environnement.
- [x] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
  - Preuve : pic `25k evt/s` (`diff=6`, `5,995 s`) -> `106` HTTP `202`, `194` HTTP `429` (`pow`), `/health` HTTP `200 healthy` (`hot=0.51 ms`, `< 1 s`) ; pic `diff=8` -> `21 779,0 évts/s` (`176/176` HTTP `202`).
- [x] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
  - Preuve : `/metrics` expose les `29` séries `hk_*` et `war-room.json` obtient `18/18` requêtes PromQL non vides sur les 5 zones.
- [ ] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
  - Constat réel (non coché) : `war-room` (`18/18`), `C` (`13/13`), `F` (`15/15`) sont à 100% ; `G` (`12/14` au repos) s'alimente pendant les essais ; `00-synthese` (`12/16`), `A` (`19/23`), `B` (`14/18`) ont 4 panneaux `cAdvisor` vides sous Docker Desktop macOS faute de labels `container_label_com_docker_compose_project`/`service`, et `D` (`10/13` au repos) a la requête officielle `abs(sum(hk_rejections_total) - hk_db_rows_rejections)` vide par mismatch de labels PromQL.
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
  - Constat réel (non coché) : `validate.py --base-url http://localhost:19443` -> **`11/11 PASS`** (`Résultat public: PASS`) ; `preflight-submission.py --stage final` -> **`6/7 PASS`** (`validateur_public_structure`, `fichiers_secrets`, `liens_hors_rendu`, `chemins_personnels`, `fichiers_superieurs_100_mio`, `marqueurs_inacheves`), seul `preuves_cochees` échoue car les 3 limites factuelles ci-dessus sur macOS restent volontairement non cochées.
- [x] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
  - Preuve : décompression de `HK2026_keycare.zip` dans un dossier neuf isolé, `docker compose -p hk2026-fresh build --pull=false && up -d --pull never` -> `GET http://localhost:19443/health` `healthy` en `13.94 s` (`hot: 1.15 ms`, `n1: 5.29 ms`, `n2: 4.28 ms`, `n3: 5.63 ms`).
- [x] `README.md` complet, aucun `.env` ni clé privée dans l'archive
  - Preuve : inspection de `HK2026_keycare.zip` -> `62` fichiers inclus, `0` fichier `.env`, `.key` ou clé privée (`README.md` complet avec architecture, choix techniques, vie privée, limites connues et procédure de réinitialisation).
