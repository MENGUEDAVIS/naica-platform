# Dérive d'inventaire (R4)

Déclencheur : inventaire de Garoua incomplet/incorrect ; la collecte ne parcourt que `inventory.yaml` + la base, elle ne découvre ni ne corrige rien.

## Principe : détecter, corriger le sûr, proposer le reste, notifier
Exécuté après chaque collecte planifiée (`job_collect_configs`) et à la demande (`POST /api/v1/inventory/drift/scan`). **Ne lit que des faits stockés** (topologie CDP/LLDP, instantanés FortiGate, ping) : aucune connexion à un équipement.

| Constat | Traitement | Détail |
|---|---|---|
| `FIELD_BACKFILL` | **Automatique** | Modèle/version/série d'un FortiGate déclarés par son propre instantané ; avant/après conservés |
| `UNREGISTERED_DEVICE` | **Automatique si IP dans un /24 déjà connu du site** | Ajouté en `protocol='none'` : supervision ping seule, la collecte le saute, aucun identifiant utilisé ; à qualifier ensuite |
| `UNREGISTERED_DEVICE` hors plage | Proposition | IP par défaut/inconnue : à examiner (ex. `192.168.10.x`) |
| `HOSTNAME_MISMATCH` | Proposition | Application admin refusée si `inventory.yaml` déclare l'ancien nom (il serait recréé à la collecte suivante) ou si le nouveau nom existe déjà |
| `IP_CONFLICT` | Proposition | Même IP sous deux noms |
| `SUSPECTED_PHANTOM` | Proposition | Jamais en ligne + 0 configuration + aucun voisin observé. **Jamais supprimé automatiquement** |
| `UNREGISTERED_AP_GROUP` | Information | Bornes FortiAP groupées par site, non ajoutées |

Jamais : suppression, fusion, changement de site, de rôle ou d'IP. Coupe-circuit : `inventory_drift.auto_apply: false` (tout devient proposition).

## Routes
`GET /api/v1/inventory/drift?status=&site=` (viewer, lecture seule) · `POST …/scan`, `POST …/{id}/apply`, `POST …/{id}/dismiss` (admin).

## Notification
Une alerte interne (`alert_type=inventory_drift`) à la création d'un constat (hors information seule). L'envoi externe reste gouverné par les politiques de notification existantes. Un constat n'est notifié qu'une fois ; un constat ignoré n'est jamais rouvert ; un constat dont la condition disparaît passe en `RESOLVED`.

## Résultat sur une copie de la base de référence (lecture seule)
19 écarts : 7 compléments FortiGate (tous les `FGT-*` avaient modèle/version/série à NULL), 4 ajouts automatiques, 4 renommages proposés (Beach, Yaoundé), 4 groupes de bornes (30 FortiAP non inventoriées).

## Limites
- Garoua : la détection ne peut révéler que ce que le CDP/LLDP et l'instantané FortiGate montrent. Un équipement jamais vu par un voisin ne peut pas être découvert sans session de découverte.
- Le rôle n'est jamais déduit : un équipement ne le déclare pas.
- Piège connu de `upsert_device` : `protocol` retombe sur `telnet` s'il est omis ; le module le passe toujours explicitement.
