"""
NAICA — Modèle réseau normalisé (« Network Truth »).

Représentation de domaine indépendante du stockage : les parseurs (Cisco, FortiGate) y
déposent des faits, l'assembleur de site les relie, l'API et l'UI les consomment. Chaque
relation porte une évidence (voir evidence.py). Pensé pour devenir le schéma PostgreSQL
(voir docs/architecture/network-truth-model.md).
"""
