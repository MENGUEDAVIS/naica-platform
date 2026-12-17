# Assurance des serveurs (Windows Server) — préparation d'architecture

**Aucune fonction de gestion de postes n'est implémentée.** NAICA n'est pas un outil d'endpoint management : WSUS/SCCM/Intune/Defender/GLPI/CMDB restent la source de vérité. Cette branche ne requiert aucun identifiant Windows et ne se connecte à aucun serveur.

## Modèle normalisé (`naica/assurance/server_model.py`)

`ServerAsset` : `hostname`, `site`, `os_family`, `os_edition` (Standard/Datacenter), `os_version` (2016/2019/2022), `build` (ex. 20348.2527), `patch_state`, `last_cumulative_update` (KB + date), `lifecycle_state` (calculé avec les **mêmes jalons séparés** que le réseau), `pending_reboot`, `server_role` (AD, hyperviseur, fichier, DHCP…), `criticality` (déclarée), `sources[]` (fournisseur, type, `retrieved_at`). Chaque champ est un `fact{value, state, source, observed_at, confidence}` : inconnu reste `value: null`.

## Fournisseurs (lecture seule, tous désactivés sauf l'export manuel)

`WsusProvider`, `SccmProvider`, `IntuneProvider`, `DefenderProvider`, `GlpiProvider`, `CmdbProvider` : contrats `servers() -> [ServerAsset]` sans implémentation (`enabled=False`, `needs_credentials=True`). `ManualExportProvider` : lignes CSV/JSON fournies par l'exploitant, états `declared`, datées — seul utilisable sans identifiant. Même discipline que les fournisseurs réseau : un échec n'efface pas la dernière valeur (stale), chaque import écrit une source auditable.

## Intégration prévue

* Cycle de vie : fournisseur Microsoft Lifecycle (flux officiel par produit + version), jalons séparés (fin du support standard / étendu, ESU) ; absence ⇒ `unknown`.
* Corrélation infrastructure : serveur critique en fin de support derrière un lien/cœur sans redondance observée ⇒ composante supplémentaire du plan de renouvellement (jamais déduite).
* Conformité : politiques internes NAICA (« OS dans le support », « patch cumulatif < N jours », « redémarrage en attente ») avec `UNKNOWN` quand la source ne répond pas.
* Hors périmètre : déploiement de patchs, inventaire logiciel poste, conformité endpoint, écriture sur les serveurs.
