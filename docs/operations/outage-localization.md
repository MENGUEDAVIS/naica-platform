# Localisation de panne d'un site (R4)

Déclencheur : incident Bonabéri (cœurs NET2/NET3), ~4 h passées à cartographier à la main quels équipements étaient morts et pourquoi.

## Ce qui existe
| Route (lecture seule, viewer) | Rôle |
|---|---|
| `GET /api/v1/sites/{site}/outage-analysis` | Cause(s) probable(s), équipements isolés, confiance, lacunes de preuve |
| `GET /api/v1/sites/{site}/single-points-of-failure` | Anticipation : équipements dont la perte en isolerait d'autres |
| `GET /api/v1/sites/{site}/state-history?hours=` | Chronologie UP/DOWN et équipements instables (intermittence) |

Moteur : `naica/analyze/outage_rca.py` (fonction pure : aucun ping, aucune écriture). Journal : table `device_state_events` (migration `0009`), alimentée par le job de ping (2 min) uniquement sur changement d'état ; rétention 90 j (`device_state_events_days`).

## Règles d'honnêteté
- L'état vient du **ping seul**. « Joint mais console en échec » n'est pas une panne réseau.
- Mesure de plus de 10 min (5 cycles de ping) = `UNKNOWN`, jamais UP/DOWN.
  Depuis le 30/11, la même règle vaut pour l'inventaire et l'assistant (`naica/status.py`, `LIVE_MEASURE_SECONDS`). Si le cycle de ping dépasse 2 min, relever `NAICA_REACHABILITY_STALE_HOURS`. Une mesure périmée ne clôt aucune alerte. Dans l'inventaire, une panne enregistrée reste affichée « hors ligne · mesure périmée » ; l'analyse de panne, elle, la classe non vérifiable.
- Un équipement DOWN sans lien observé vers le pare-feu est **non placé** : jamais désigné comme cause.
- Un équipement qui répond alors que la topologie le dit coupé est listé (`alive_despite_cut`) : lacune de preuve.
- Confiance HIGH / MEDIUM / LOW selon la fraîcheur et le statut (confirmé/inféré) des liens vers l'amont vivant.
- Intermittence : >= 4 changements d'état en 60 min (paramétrable).

## Limites
Raisonne sur les liens CDP/LLDP **observés** (souvent anciens : preuve marquée `stale`). Une redondance jamais observée apparaît comme point unique. Le journal d'état commence à la mise en service : aucune chronologie rétroactive. 

## Alerte (reliée à la localisation)
Après chaque cycle de ping (`job_ping_all`, 2 min), `naica/outage_alerting.py` analyse les sites concernés (faits stockés, aucun réseau) et ouvre des alertes `site_outage` / `device_flapping`. Un échec de ce module ne casse jamais le ping.

| Règle | Comportement |
|---|---|
| Confirmation | Alerte après `confirm_cycles` cycles consécutifs (défaut 2 ≈ 4 min) ; une panne disparue avant n'alerte jamais |
| Seuil | Cause de niveau cœur/distribution (tier <= 3), ou >= `min_isolated` (2) équipements isolés, ou site isolé ; une feuille seule n'alerte pas |
| Sévérité | `CRITIQUE` site isolé · `HAUTE` cœur/distribution ou >= 10 isolés · `MOYENNE` sinon |
| Dédoublonnage | Une alerte par panne, titre stable (« Panne localisée sur <site> : <causes> ») ; les compteurs sont dans la description |
| Escalade / scission | Une panne qui recoupe une alerte ouverte la remplace aussitôt, sans nouvelle attente ni faux « rétabli » |
| Clôture | Après `clear_cycles` (2) sans la condition : alerte acquittée + avis `site_outage_recovered` (BASSE) |
| Mesure inconnue | Pings périmés : on ne clôt PAS (l'absence de mesure ne prouve pas un rétablissement) |
| Intermittence | >= 4 changements d'état en 1 h : alerte `device_flapping` par équipement, immédiate |

`GET /api/v1/outages/active` liste les pannes suivies (`confirmed=false` = en cours de confirmation). Réglages : section `outage_alert:` de `settings.yaml`.
Les alertes passent par la projection canonique existante (testé) et les politiques de notification : aucun envoi externe n'est ajouté ici.

Limite connue : le dédoublonnage legacy fusionne par (équipement, type). Une escalade dont l'équipement principal reste le même met à jour l'alerte existante (titre et description) au lieu d'en créer une.

### Vantage guard (added 2026-11-17)
The ping vantage is the NAICA host. If at least 70% of the devices with a fresh measurement are down, on at least 3 sites and at least 10 devices, NAICA raises one `vantage_lost` alert (HAUTE, quiet hours do not delay it, default policy `default-vantage-lost`) and suspends per-site outage alerts until the condition clears (2 cycles). Thresholds: `outage_alert.vantage_*` (heuristic, see matrix M28). A real fleet-wide outage would first be reported as a vantage problem: the alert text tells the operator to check the NAICA host network first.
