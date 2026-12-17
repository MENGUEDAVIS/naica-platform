# NAICA — Planificateur de remédiation architecture-aware

Code : `backend/naica/compliance/treatment.py`, `planners/{telnet,vlan1}.py`. API : `POST /api/v1/compliance/treatments/plan`.

## Modèle

`Finding (évaluation FAIL) → TreatmentOption[] → ChangePlan → Commands`.
`TreatmentOption` : titre, objectif, réduction de risque (+ justification), impact opérationnel, **prérequis** (`met | unmet | unknown`, chacun avec ses preuves et « comment l'établir »), actifs touchés, dépendances,
étapes de validation, stratégie de retour arrière, commandes/gabarits (phases `prepare | apply | cleanup`), niveau d'automatisation.
Niveaux : `advisory` (rien d'exécutable) · `assisted` (dry-run + validation humaine via le mode édition) · `approval_required`. **Aucune remédiation autonome** (le niveau n'existe pas dans le modèle).
`ready` = tous les prérequis `met` ET des commandes ET niveau ≠ advisory : un prérequis `unknown` bloque. Les commandes passent dans `edit.guardrails.check_commands` ;
un plan avec `<PARAMÈTRE>` ouvert n'est pas `submittable`. L'application reste le mode édition existant (dry-run d'abord).

## Sources de preuve

Network Truth (`SiteView` : VLAN, sous-réseaux, passerelles, FHRP, liens/trunks, adjacences), running-config et `show` de l'équipement, inventaire (protocole, rebond), et **attestations humaines**
(console de secours, joignabilité de NAICA, VLAN cible choisi, IP allouée, plan des dépendants) tracées au nom de l'opérateur. NAICA ne suppose jamais ce qu'aucune collecte ne prouve.

## Cas 1 — VLAN 1 / VLAN de gestion (NAICA-MGMT-005, NAICA-L2-001)

Faits établis : IP de gestion et son interface (SVI Vlan1 ?), sous-réseau et **équipements dépendants** (même sous-réseau), passerelle et propriétaires, trunks vers les voisins (porteurs du VLAN 1 ? voisin = passerelle / dépendant / rebond / indépendant),
rebond NAICA dans le VLAN 1, VLAN de gestion **déjà existant** dans le site (nom, sous-réseau ET passerelle prouvés).
Options : **A migrer vers un VLAN dédié** (prérequis : VLAN cible choisi — jamais par défaut, sous-réseau/passerelle établis, VLAN défini sur l'équipement et porté par les trunks du chemin, FHRP stable, IP allouée, NAICA joint le sous-réseau, dépendants traités, rebond, console) ·
**B durcissement intermédiaire** (ACL VTY ; retrait du VLAN 1 uniquement des trunks sans dépendance de gestion observée) · **P retirer le VLAN 1 des trunks** quand la gestion est déjà ailleurs · **C exception** encadrée.
Recommandation : A seulement si prête ; sinon B (avec la liste des prérequis bloquants et des dépendants) ; sinon C « en dernier recours ». Aucune valeur « VLAN 999 » n'est jamais proposée : le masque et la passerelle viennent de Network Truth, le reste reste `<PARAMÈTRE>`.
La libération du VLAN 1 est une phase `cleanup` distincte, à n'appliquer qu'après validation du nouvel accès.

## Cas 2 — Telnet → SSH (NAICA-MGMT-001)

Faits : NAICA s'est-il déjà authentifié en SSH (protocole d'inventaire `ssh` + observation fraîche) ; capacité SSH (`show ip ssh`, désormais collecté ; image K9) ; compte local/AAA et `login local` ; prérequis crypto (`ip domain-name`, `ip ssh version 2`) ;
ACL VTY et couverture de la source NAICA (`collection.collector_ip`) ; chemin d'accès — **le pivot NAICA ouvre `telnet <ip>` depuis le rebond** (`_connect_with_pivot`) : couper Telnet casserait l'accès ; console de secours (attestation).
Verdict `immediate_ssh_only ∈ {SAFE, NOT_SAFE, UNKNOWN}` + raisons. Exemple : « Telnet est non conforme. La migration SSH seule immédiate n'est PAS SÛRE : NAICA n'a jamais prouvé d'accès SSH. Première action : valider/créer l'accès SSH (Telnet conservé). »
Options : adapter le chemin d'accès (si rebond) · **valider/créer SSH en conservant Telnet** · restreindre Telnet par ACL · **SSH seul** (`approval_required`, appliqué sans `write memory`, nouvelle session SSH avant sauvegarde) · exception.
Reprend la leçon CFAO (switches PoE, SSH « Cisco-1.25 », Paramiko < 5) : joignable en Telnet ≠ joignable en SSH.

## Limites

Pas de découverte de la source réelle de NAICA (d'où les attestations) ; le chemin de gestion est approché par les liens CDP/LLDP du site ; pas de simulation de routage ; les gabarits supposent IOS/IOS-XE ;
`guardrails.py` ne modélise toujours pas les dépendances de gestion (le planificateur les porte ; un durcissement des garde-fous qui lirait le plan est une suite logique).
