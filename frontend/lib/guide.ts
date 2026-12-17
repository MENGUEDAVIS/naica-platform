/**
 * Contenu du guide intégré NAICA (données pures, sans React : testable avec `node --test`).
 * Chaque affirmation a été vérifiée contre l'implémentation — voir docs/remediation/rc2-onboarding-documentation.md.
 */

export type Block =
  | { t: "p"; text: string }
  | { t: "steps"; items: string[] }
  | { t: "list"; items: string[] }
  | { t: "note"; text: string }
  | { t: "warn"; text: string }
  | { t: "code"; text: string }
  | { t: "table"; head: string[]; rows: string[][] }
  | { t: "image"; src: string; alt: string; caption?: string };

export type GuidePart = "usecases" | "usage" | "operator" | "admin" | "reference";
export type GuideRole = "viewer" | "operator" | "admin";

export interface Section {
  id: string;
  title: string;
  part: GuidePart;
  /** Rôle minimal pour utiliser les actions décrites (affiché en badge). Absent = tous. */
  minRole?: GuideRole;
  intro?: string;
  blocks: Block[];
}

export const PART_LABELS: Record<GuidePart, string> = {
  usecases: "Cas d'usage par profil",
  usage: "Guide d'utilisation",
  operator: "Guide de l'opérateur",
  admin: "Guide de l'administrateur",
  reference: "Référence",
};

export const SECTIONS: Section[] = [
  /* =============================== CAS D'USAGE PAR PROFIL =============================== */
  {
    id: "uc-dsi",
    part: "usecases",
    title: "Cas d'usage DSI — Préparer un comité de direction et arbitrer le renouvellement",
    intro:
      "Parcours de bout en bout pour préparer une revue de direction : lecture des indicateurs globaux, comparaison des sites, priorisation budgétaire du renouvellement et export du rapport Direction.",
    blocks: [
      {
        t: "steps",
        items: [
          "Ouvrez /direction (onglet Synthèse) : lisez les quatre indicateurs clés (score moyen du parc, disponibilité des sites, risques de sécurité confirmés et exposition cycle de vie) ainsi que la liste des décisions prioritaires.",
          "Basculez sur /direction#sites : comparez les cartes de sites deux tons (nombre d'équipements, latence moyenne, score de conformité et niveau de confiance) pour repérer les agences qui nécessitent un arbitrage immédiat.",
          "Passez sur /direction#renewal : visualisez la synthèse de renouvellement par site et par horizon (Immédiat, 0–6 mois, 6–12 mois, 12–24 mois).",
          "Ouvrez /cycle-de-vie pour filtrer la liste complète par site, rôle ou horizon, puis cliquez sur un équipement pour ouvrir sa fiche pleine page /cycle-de-vie/[hostname] : vérifiez ses 7 composantes de score, ses jalons EoS/EoL constructeur et son état en direct.",
          "Terminez sur /rapports : téléchargez ou générez le rapport au format PDF pour le public « Direction » (synthèse factuelle sans détail technique superflu).",
        ],
      },
      {
        t: "note",
        text: "Sur un site à confiance LIMITED ou UNKNOWN, l'absence de risque affiché ne signifie pas un site sain : la synthèse Direction mentionne explicitement les zones sans preuve suffisante.",
      },
    ],
  },
  {
    id: "uc-resp-it",
    part: "usecases",
    title: "Cas d'usage Responsable IT — Piloter les priorités hebdomadaires et la conformité",
    intro:
      "Routine hebdomadaire pour suivre la santé opérationnelle des sites, arbitrer les incidents récurrents, suivre le plan de renouvellement et partager un point d'avancement structuré.",
    blocks: [
      {
        t: "steps",
        items: [
          "Commencez sur /pilotage : passez en revue les arbitrages en attente, les sites sous surveillance, la progression de la conformité et le backlog de traitements.",
          "Ouvrez /incidents pour examiner les incidents actifs ou récurrents, vérifier les causes racines (confirmées vs candidates) et contrôler les tickets Helpdesk remis au collecteur.",
          "Consultez /cycle-de-vie afin d'identifier les équipements critiques à horizon Immédiat ou 0–6 mois et vérifier si des composantes inconnues sous-estiment leur priorité.",
          "Rendez-vous sur /rapports pour générer le rapport « Responsable IT » (HTML ou PDF) couvrant santé des sites, WAN, conformité, CVE confirmées, cycle de vie et couverture.",
        ],
      },
      {
        t: "note",
        text: "Les rapports par public (dont Responsable IT) n'ouvrent jamais de ticket GLPI et indiquent toujours la fraîcheur des preuves ainsi que la disponibilité de la comparaison avec la période précédente.",
      },
    ],
  },
  {
    id: "uc-operateur",
    part: "usecases",
    title: "Cas d'usage Opérateur réseau — Diagnostiquer une panne site et investiguer un équipement",
    intro:
      "Enchaînement opérationnel pour qualifier une alerte ou une coupure de site, vérifier la topologie et lancer une investigation en lecture seule sans risque sur la production.",
    blocks: [
      {
        t: "steps",
        items: [
          "Ouvrez l'accueil opérateur (/) : repérez immédiatement les urgences dans la file à traiter (incidents actifs, alertes critiques, tickets en échec, sites à confiance limitée).",
          "Cliquez sur /incidents pour regrouper les alertes par cause probable : distinguez une cause confirmée d'une cause candidate et vérifiez la chronologie des preuves.",
          "Consultez /sites puis la fiche d'assurance du site concerné pour contrôler l'état WAN (MTN / Orange), la couverture et les liens confirmés ou déduits.",
          "Ouvrez /parc (ou la fiche de l'équipement) pour vérifier la joignabilité, les ports, la dernière configuration collectée et les dérives récentes.",
          "Utilisez /assistant (tapez « @ » pour cibler l'équipement) pour lancer l'agent d'investigation en lecture seule, ou vérifiez le routage en direct depuis /topologie-l3 avant d'acquitter, créer un ticket Helpdesk ou résoudre l'incident.",
        ],
      },
      {
        t: "warn",
        text: "L'agent d'investigation exécute uniquement des commandes de consultation en lecture seule et reste purement consultatif : confirmez toujours un diagnostic à partir des preuves collectées.",
      },
    ],
  },
  {
    id: "uc-auditeur",
    part: "usecases",
    title: "Cas d'usage Auditeur sécurité — Évaluer la conformité CIS/ANSSI et vérifier les preuves",
    intro:
      "Démarche d'audit factuelle pour contrôler les écarts normatifs, séparer les vulnérabilités confirmées des hypothèses, consulter la piste d'audit et exporter les preuves.",
    blocks: [
      {
        t: "steps",
        items: [
          "Ouvrez /conformite : examinez les cinq familles de contrôles (PASS / FAIL / UNKNOWN) rattachées aux référentiels ISO 27001:2022, CIS IOS et ANSSI, ainsi que les exceptions formellement approuvées.",
          "Poursuivez sur /vulnerabilites : distinguez les CVE à applicabilité « Confirmée » (prouvée par version et exposition) des CVE « Possible » (non confirmées).",
          "Vérifiez la traçabilité sur /audit : chaque résolution d'alerte ou d'incident, changement de rôle, approbation d'exception ou envoi de notification y est horodaté et immuable.",
          "Consultez /cycle-de-vie pour mesurer l'exposition liée aux équipements en fin de support sécurité (EoL) et générez le rapport « Auditeur » depuis /rapports (provenance, fraîcheur des preuves et sections IA déclarées).",
        ],
      },
      {
        t: "note",
        text: "Une exception de conformité acceptée n'efface jamais le statut FAIL technique : elle ajoute une couche de gouvernance traçable (justification, contrôles compensatoires, responsable et date d'expiration).",
      },
    ],
  },
  {
    id: "uc-admin",
    part: "usecases",
    minRole: "admin",
    title: "Cas d'usage Administrateur — Configurer les connecteurs, gérer les rôles et sécuriser les changements",
    intro:
      "Configuration centralisée de la plateforme : paramétrage des cinq onglets de /parametres, intégration des outils tiers, gouvernance des accès et contrôle du verrou d'écriture live.",
    blocks: [
      {
        t: "steps",
        items: [
          "Ouvrez /parametres et parcourez les 5 onglets de configuration : Assistant IA (URL locale ou distante, modèle, clé chiffrée), Collecte & planification (intervalles, parallélisme, rapport quotidien), Sécurité & FortiGate (CVSS minimum, API FortiOS), Notifications e-mail (SMTP, TLS, destinataires) et Connecteurs externes (NetBox, Zabbix, PRTG, GLPI, OpenNMS, SIEM).",
          "Rendez-vous sur /utilisateurs pour créer les comptes nominatifs, attribuer le principe du moindre privilège (Lecteur, Opérateur, Administrateur) et réinitialiser les mots de passe si besoin.",
          "Vérifiez la politique de changement sécurisé : le verrou serveur NAICA_LIVE_CONFIG_APPLY_ENABLED reste désactivé par défaut afin que seule la simulation (dry-run) soit autorisée sur l'ensemble de l'interface.",
          "Pour les réglages avancés non exposés dans l'interface (Teams, routage GLPI MTN/Orange, hystérésis WAN, rapports planifiés par public), mettez à jour config/settings.yaml puis redémarrez le service backend.",
        ],
      },
      {
        t: "warn",
        text: "Les secrets saisis dans /parametres sont chiffrés dans le coffre Fernet et ne sont jamais réaffichés. Le verrou NAICA_LIVE_CONFIG_APPLY_ENABLED dépend exclusivement de l'environnement serveur et ne doit jamais être levé hors fenêtre de changement approuvée.",
      },
    ],
  },
  {
    id: "uc-lecteur",
    part: "usecases",
    title: "Cas d'usage Lecteur — Suivre l'état du parc et consulter les rapports sans risque de modification",
    intro:
      "Accès en consultation complète pour suivre la disponibilité des sites, explorer l'inventaire et télécharger les rapports déjà générés, sans possibilité d'altérer la supervision.",
    blocks: [
      {
        t: "steps",
        items: [
          "Appuyez sur Ctrl+K depuis n'importe quelle page pour rechercher instantanément un site, un équipement (nom, IP, numéro de série), un incident, une CVE ou un ticket.",
          "Consultez /sites, /parc et /cycle-de-vie pour suivre la santé globale, les scores de conformité et les horizons de renouvellement sans aucun risque d'action involontaire.",
          "Ouvrez /rapports pour télécharger les rapports HTML ou PDF déjà générés par les opérateurs ou planifiés par la DSI.",
          "Utilisez /documentation et le Glossaire (#glossaire) pour comprendre les indicateurs (confiance, couverture, fraîcheur des preuves) et sollicitez au besoin une explication IA consultative depuis une fiche.",
        ],
      },
      {
        t: "note",
        text: "Avec le rôle Lecteur (viewer), les boutons d'action (acquittement, collecte, génération de rapport, création de ticket) sont masqués et bloqués côté serveur.",
      },
    ],
  },

  /* =============================== GUIDE D'UTILISATION =============================== */
  {
    id: "prise-en-main",
    part: "usage",
    title: "Prise en main",
    intro:
      "NAICA (Network AI & Operations Agent) supervise le réseau de CFAO Mobility Cameroun : il collecte les configurations des équipements, mesure leur joignabilité et les liens WAN, évalue la conformité, les vulnérabilités et le cycle de vie, regroupe les alertes en incidents et vous aide à décider.",
    blocks: [
      { t: "p", text: "Connectez-vous avec le compte fourni par la DSI. La barre latérale regroupe les pages par famille : Supervision, Analyse, Exploitation, Aide et (administrateurs) Administration. Ctrl+K ouvre la recherche rapide : pages, sites, équipements (nom, IP, numéro de série), alertes, incidents, CVE, tickets et traitements ; flèches puis Entrée pour ouvrir, Échap pour fermer. Un fil d'Ariane et un bouton « Retour » figurent sur les pages de détail." },
      {
        t: "table",
        head: ["Rôle", "Ce que vous pouvez faire"],
        rows: [
          ["Lecteur (viewer)", "Consulter toutes les pages, télécharger les rapports déjà générés, utiliser l'assistant IA et demander une explication IA depuis une fiche. Aucune action de modification."],
          ["Opérateur (operator)", "Tout ce qui précède + acquitter, mettre en sourdine, résoudre et rouvrir des alertes ; résoudre un incident ; créer ou relancer un ticket ; lancer une collecte ; sonder le WAN et gérer les liens supervisés ; ajouter ou modifier un équipement ; exécuter des commandes de consultation ; générer un rapport ; demander une exception de conformité et changer le statut d'un traitement."],
          ["Administrateur (admin)", "Tout ce qui précède + gérer les utilisateurs, modifier les paramètres, supprimer un équipement, approuver ou révoquer une exception de conformité, importer des jalons de cycle de vie."],
        ],
      },
      { t: "note", text: "Les boutons d'action n'apparaissent que si votre rôle le permet, et le serveur refuse l'action même si l'interface est contournée. Un bouton absent est une question de droits, pas une panne." },
      { t: "note", text: "L'introduction de première connexion se rouvre avec le bouton « Revoir l'introduction » en haut de cette page." },
    ],
  },
  {
    id: "vue-ensemble",
    part: "usage",
    title: "Vue d'ensemble",
    intro: "La page d'accueil répond d'abord à « qu'est-ce qui demande mon attention ? ».",
    blocks: [
      {
        t: "list",
        items: [
          "Centre d'action : huit cartes cliquables — incidents actifs, alertes critiques, tickets à traiter, échecs d'envoi de tickets, sites à confiance limitée, traitements bloqués, CVE critiques confirmées, lacunes de connaissance. Chaque carte renvoie vers la page où agir.",
          "Indicateurs : score de conformité moyen, équipements (joignables, hors ligne, inconnus : jamais mesurés ou mesure de plus de 10 minutes), constats critiques, alertes actives, dérives de configuration sur 24 h.",
          "Sites, équipements les plus à risque, non-conformités les plus fréquentes, alertes récentes.",
          "Quatre vues de lecture (Complet, DSI, NOC, RSSI) réordonnent les indicateurs selon le métier.",
        ],
      },
      { t: "warn", text: "Un indicateur à zéro n'est une bonne nouvelle que si la preuve est fraîche et le site bien connu. Sur un site à confiance restreinte (LIMITED) ou indéterminée (UNKNOWN), l'absence d'alerte n'implique PAS une infrastructure saine." },
    ],
  },
  {
    id: "parc",
    part: "usage",
    title: "Parc / Inventaire",
    intro: "Liste de tous les équipements, regroupés par famille (cœur, distribution, accès, PoE, pare-feu).",
    blocks: [
      { t: "p", text: "Utilisez la recherche (nom, IP, modèle) et les pastilles de site pour filtrer. Cliquez sur un nom pour ouvrir la fiche de l'équipement. La joignabilité est à trois états : un équipement jamais mesuré est « inconnu », jamais vert." },
      { t: "p", text: "Ajouter un équipement (opérateur) :" },
      {
        t: "steps",
        items: [
          "Cliquez sur « Ajouter un équipement ».",
          "Renseignez le nom d'hôte, l'adresse IP et le site (obligatoires), puis le rôle.",
          "Choisissez le protocole : SSH ou Telnet. En cas de doute, laissez SSH : la vérification teste les deux et retient celui qui répond.",
          "Identifiants : si l'accès demande un compte, renseignez l'utilisateur ET le mot de passe. Si seul un mot de passe de ligne est demandé, laissez l'utilisateur vide.",
          "Cliquez sur « Enregistrer & vérifier » : NAICA se connecte et exécute un « show version » pour confirmer l'accès, le modèle et la version.",
        ],
      },
      { t: "p", text: "Modifier : l'icône crayon rouvre le formulaire (le nom d'hôte est verrouillé, c'est la clé ; un mot de passe laissé vide n'est pas modifié). Supprimer (administrateur) : icône corbeille ; les secrets de l'équipement sont purgés du coffre chiffré." },
      { t: "warn", text: "Les mots de passe ne sont jamais stockés en clair : ils sont chiffrés dans un coffre (Fernet) et jamais réaffichés." },
    ],
  },
  {
    id: "fiche-equipement",
    part: "usage",
    title: "Fiche d'un équipement",
    intro: "Accessible depuis le Parc, les sites ou l'IPAM. L'en-tête rappelle l'identité, le site, la joignabilité et le score.",
    blocks: [
      {
        t: "list",
        items: [
          "Réseau : façade du switch (état des ports, trunks, voisins), VLAN et voisinages issus des tables collectées.",
          "Routage : routes et passerelles collectées.",
          "Trafic : débits issus des compteurs SNMP. Vide = SNMP non actif ou pas encore passé.",
          "Configuration : dernière configuration collectée et historique des dérives (comparaison entre deux collectes).",
          "Console / Édition : commandes de consultation et simulation (dry-run) des changements avec garde-fous. L'application réelle est verrouillée par défaut (voir « Verrou d'application de configuration live »).",
          "Conformité : les contrôles de l'équipement (PASS / FAIL / UNKNOWN) avec leurs preuves, la correction proposée et la référence normative.",
        ],
      },
    ],
  },
  {
    id: "ipam",
    part: "usage",
    title: "IPAM / Adressage",
    intro: "Inventaire des adresses et des équipements terminaux (postes, imprimantes, caméras, points d'accès) découverts automatiquement.",
    blocks: [
      { t: "p", text: "NAICA croise la table ARP (IP ↔ MAC), les tables MAC des switches (MAC ↔ port) et les voisinages CDP/LLDP, puis identifie le constructeur via la base OUI." },
      {
        t: "list",
        items: [
          "Hôtes : nom, type, IP, MAC, VLAN et point d'attache (switch · port).",
          "Sous-réseaux : occupation, passerelle et adresses libres.",
          "Anomalies : IP dupliquées, MAC vue sur plusieurs ports, sous-réseaux sans passerelle.",
        ],
      },
      { t: "warn", text: "Certaines lignes n'ont pas d'IP : ce sont des équipements vus uniquement comme une MAC sur un port, dont l'IP n'apparaît dans aucune table ARP collectée. NAICA ne l'invente pas." },
    ],
  },
  {
    id: "sites",
    part: "usage",
    title: "Sites (Cartographie)",
    intro: "Une carte par site avec sa confiance, ses équipements, son état WAN et un accès à la fiche d'assurance.",
    blocks: [
      {
        t: "list",
        items: [
          "Pastille de confiance : AUTHORITATIVE, PARTIAL, LIMITED ou UNKNOWN. Survolez-la pour lire le motif.",
          "Présence par rôle (cœur, distribution, accès, pare-feu…) selon l'inventaire : un rôle « non déclaré » n'est pas un rôle en panne.",
          "Pastille WAN : état du site d'après les mesures disponibles ; « aucune mesure » reste affiché comme tel.",
          "Cliquez sur un site pour ouvrir son assurance.",
        ],
      },
      {
        t: "table",
        head: ["Confiance", "Signification"],
        rows: [
          ["AUTHORITATIVE", "Découverte complète et récente, structure validée, aucune liaison de cœur obsolète."],
          ["PARTIAL", "Topologie exploitable mais reposant sur des observations de plus de 48 h ou sur des écarts structurels."],
          ["LIMITED", "Seul un petit sous-ensemble est connu (par exemple le pare-feu seul) ou la couverture est trop faible."],
          ["UNKNOWN", "Données insuffisantes pour reconstruire le site."],
        ],
      },
    ],
  },
  {
    id: "assurance-site",
    part: "usage",
    title: "Assurance d'un site",
    intro: "La fiche d'un site suit l'ordre d'une décision d'exploitation : d'abord ce qui demande une action, ensuite les détails techniques.",
    blocks: [
      {
        t: "steps",
        items: [
          "Bandeau d'attention : incidents actifs, alertes, traitements bloqués, confiance du site (avec l'avertissement « absence d'alerte ≠ site sain » si LIMITED ou UNKNOWN).",
          "Opérations & incidents du site : alertes, incidents canoniques, tickets et journal d'audit.",
          "Traitements : plans de correction, prérequis, bloqueurs.",
          "Confiance, couverture et lacunes de connaissance : pourquoi NAICA est plus ou moins sûr de lui.",
          "Synthèses métier : conformité (PASS / FAIL / UNKNOWN), CVE (confirmées / possibles), cycle de vie, plan de renouvellement.",
          "Vérité réseau & topologie (repliable) : liens confirmés ou déduits, VLAN, sous-réseaux, routage.",
        ],
      },
      { t: "note", text: "Un lien ou un contrôle « confirmé » repose sur une preuve ; « déduit » est une inférence ; « obsolète » a plus de 48 h. Le tiroir de preuve donne la source, l'horodatage et la fraîcheur." },
    ],
  },
  {
    id: "wan",
    part: "usage",
    title: "Météo WAN",
    intro: "Supervision des accès opérateurs (MTN / Orange) à partir des health-checks SD-WAN des FortiGate. Les anciens pings vers les routeurs opérateur ne sont plus affichés : ils étaient biaisés par le SD-WAN.",
    blocks: [
      { t: "p", text: "Une carte par site. Elle donne l'état du site et, pour chaque lien, la latence, la perte de paquets et un état : OK, Dégradé ou HS." },
      {
        t: "table",
        head: ["État du site", "Signification"],
        rows: [
          ["Nominal", "Tous les liens mesurés répondent normalement."],
          ["Dégradé", "Au moins un lien est hors service ou dégradé ; le site tient sur l'autre opérateur."],
          ["Isolé", "Tous les liens mesurés sont hors service."],
        ],
      },
      { t: "p", text: "« Sonder maintenant » (opérateur) lance une mesure immédiate. La sonde automatique tourne toutes les schedule.wan_probe_minutes minutes (1 par défaut dans le fichier d'exemple)." },
      { t: "p", text: "« Gérer les liens » (opérateur) déclare les liens supervisés : site, opérateur et adresse d'accès ; modification et retrait possibles. Les modifications sont prises en compte à la sonde suivante." },
      { t: "note", text: "Une panne n'est confirmée qu'après plusieurs observations consécutives (hystérésis, 2 par défaut pour « hors service » et pour « rétabli », 3 pour « dégradé »). Une oscillation sous le seuil ne crée ni alerte, ni incident, ni notification, ni ticket. Une dégradation ne devient une alerte que si operational.wan.alert_on_degraded est activé." },
      { t: "warn", text: "Les seuils par défaut sont des valeurs sûres validées hors ligne. Les valeurs réelles du réseau CFAO restent à valider." },
    ],
  },
  {
    id: "maintenances",
    part: "usage",
    title: "Maintenances opérateurs",
    intro: "Déclaration des fenêtres de maintenance planifiées des opérateurs télécoms afin d'éviter les fausses alertes WAN pendant les travaux annoncés.",
    blocks: [
      {
        t: "list",
        items: [
          "Déclaration d'une fenêtre : site concerné, opérateur (MTN, Orange…), plage horaire (début / fin) et référence du ticket ou avis de travaux.",
          "Suivi des fenêtres actives, à venir et passées avec traçabilité de l'opérateur déclarant.",
          "Pendant une fenêtre active, les coupures ou dégradations attendues sur le lien déclaré sont corrélées à la maintenance au lieu d'être escaladées comme pannes imprévues.",
        ],
      },
      { t: "note", text: "La déclaration d'une maintenance n'interrompt pas la collecte ni la mesure : les observations restent enregistrées pour vérifier le rétablissement à l'issue de la fenêtre." },
    ],
  },
  {
    id: "flux",
    part: "usage",
    title: "Flux / Bande passante",
    intro: "Analyse NetFlow : qui consomme la bande passante, quel service et quel site.",
    blocks: [
      { t: "list", items: ["Sites consommateurs, applications, top émetteurs (nommés via l'IPAM) et conversations.", "Fenêtre d'analyse : 1 h, 6 h, 24 h, 7 j."] },
      { t: "warn", text: "La page nécessite que des équipements exportent du NetFlow vers NAICA. Les Catalyst d'accès ne le supportent pas : la page affiche alors le bandeau d'activation. Pour la bande passante au quotidien, utilisez l'onglet Trafic d'un équipement (SNMP)." },
    ],
  },
  {
    id: "capacite",
    part: "usage",
    title: "Capacité & SLA interfaces",
    intro: "Suivi de l'utilisation de la bande passante sur les interfaces réseau et des tendances de respect des objectifs SLA.",
    blocks: [
      {
        t: "list",
        items: [
          "Taux d'utilisation (entrée / sortie) et saturation par interface sur les équipements supervisés en SNMP.",
          "Identification des liens proches de la congestion et suivi des tendances SLA par site et par équipement.",
          "Aide à la planification de capacité (dimensionnement d'uplinks, liens inter-switches et accès WAN).",
        ],
      },
      { t: "note", text: "Les courbes et indicateurs de capacité s'appuient sur les compteurs SNMP collectés : une interface sans relevé récent reste marquée sans donnée plutôt qu'à zéro." },
    ],
  },
  {
    id: "wifi",
    part: "usage",
    title: "Supervision Wi-Fi",
    intro: "Visibilité sur les points d'accès, les contrôleurs sans fil et les clients Wi-Fi observés sur les sites.",
    blocks: [
      {
        t: "list",
        items: [
          "Inventaire des points d'accès (AP) et contrôleurs sans fil observés, rattachés à leur site et à leur port switch d'attache.",
          "Suivi de la disponibilité des bornes, de la répartition des clients sans fil et des éventuelles zones sans remontée.",
          "Complément naturel de l'IPAM pour localiser rapidement un poste ou un terminal mobile sur un site.",
        ],
      },
    ],
  },
  {
    id: "alertes",
    part: "usage",
    title: "Alertes",
    intro: "Une alerte est un signal opérationnel qui demande une action. Elle est distincte d'un constat de conformité.",
    blocks: [
      {
        t: "table",
        head: ["État", "Sens"],
        rows: [
          ["Ouverte / Rouverte", "Demande une action."],
          ["Acquittée", "Prise en charge par quelqu'un ; reste active."],
          ["Mise en sourdine", "Masquée pour une durée avec un motif ; observée mais non escaladée."],
          ["Résolue", "Fermée avec un motif obligatoire."],
        ],
      },
      { t: "p", text: "Le panneau d'une alerte donne le contexte (site, équipement, incident rattaché), la priorité et ses composantes, la preuve et sa fraîcheur, le rayon d'impact, les changements corrélés, l'explication (déterministe, IA sur demande), les tickets et le journal d'audit." },
      { t: "note", text: "Les alertes remontent des transitions observées (par exemple lien WAN confirmé hors service), pas d'un instantané brut de sonde. Les notifications suivent les politiques décrites dans le guide de l'administrateur." },
    ],
  },
  {
    id: "incidents",
    part: "usage",
    title: "Incidents",
    intro: "Un incident regroupe des alertes corrélées (même site, même cause apparente) pour traiter une panne une seule fois.",
    blocks: [
      {
        t: "list",
        items: [
          "Compteurs : incidents actifs, sites impactés, hors ligne (mesuré), résolus (historique).",
          "Fiche : équipement principal concerné, périmètre touché, alertes rattachées, chronologie de preuves, tickets, explication.",
          "Corrélation : confirmée, candidate, possible ou indéterminée. Une cause « candidate » est une hypothèse, jamais un fait établi ; la fiche écrit « cause racine non confirmée » tant qu'elle ne l'est pas.",
          "Résoudre un incident (opérateur) demande un motif ou une action corrective et s'inscrit au journal d'audit.",
        ],
      },
    ],
  },
  {
    id: "situations",
    part: "usage",
    title: "Situations actives",
    intro: "Synthèse par site des situations ouvertes, classées par impact métier et par ancienneté pour prioriser l'exploitation.",
    blocks: [
      {
        t: "list",
        items: [
          "Regroupement consolidé des situations en cours par site, ordonnées par niveau d'impact et durée d'ouverture.",
          "Lecture rapide de la gravité, du nombre de signaux rattachés et de l'état de prise en charge.",
          "Accès direct aux incidents, alertes et fiches d'assurance de site pour engager le diagnostic.",
        ],
      },
    ],
  },
  {
    id: "pannes",
    part: "usage",
    title: "Analyse des pannes (cause racine)",
    intro: "Corrélation des pannes, détection du flapping et distinction explicite entre cause racine candidate et cause racine confirmée.",
    blocks: [
      {
        t: "list",
        items: [
          "Corrélation topologique et temporelle des événements d'indisponibilité pour isoler l'équipement ou le lien à l'origine de la panne.",
          "Détection des oscillations répétées (flapping) sur les liens ou interfaces afin de distinguer une instabilité chronique d'une coupure franche.",
          "Qualification transparente : une cause « candidate » reste une hypothèse à vérifier tant que les preuves collectées ne l'ont pas confirmée.",
        ],
      },
      { t: "warn", text: "Une cause racine candidate n'est jamais présentée comme un fait établi : appuyez-vous toujours sur les preuves horodatées et la topologie avant d'engager une intervention." },
    ],
  },
  {
    id: "conformite",
    part: "usage",
    title: "Conformité",
    intro: "Deux lectures complémentaires : les familles de contrôles (PASS / FAIL / UNKNOWN) et le score historique par règles CIS / ANSSI.",
    blocks: [
      {
        t: "table",
        head: ["État d'un contrôle", "Sens"],
        rows: [
          ["PASS", "Preuve fraîche qui atteste la conformité."],
          ["FAIL", "Écart constaté. Une exception acceptée n'efface pas ce FAIL technique : elle ajoute un statut de gouvernance."],
          ["UNKNOWN", "Preuve manquante ou obsolète (> 48 h). Jamais compté comme conforme."],
          ["NOT_APPLICABLE", "Le contrôle ne s'applique pas à l'équipement."],
        ],
      },
      { t: "p", text: "Le catalogue est organisé en cinq familles (plan de gestion, couche 2, segmentation, supervision, cycle de vie) et rattaché à trois référentiels (ISO 27001:2022, CIS IOS, ANSSI). Chaque politique affiche son objectif, ses preuves et ses équipements concernés." },
      { t: "p", text: "Exceptions : un opérateur peut demander une exception (justification, contrôles compensatoires, responsable, expiration bornée) ; seul un administrateur l'approuve ou la révoque, et le demandeur ne peut pas approuver la sienne." },
      { t: "p", text: "Score historique (vue « Constats détaillés ») : quinze règles pondérées, partant de 100." },
      { t: "code", text: "Score = max(0, 100 − Σ poids des règles non conformes)" },
      { t: "table", head: ["Sévérité", "Poids retranché", "Règles"], rows: [["CRITIQUE", "15 points", "5"], ["HAUTE", "8 points", "5"], ["MOYENNE", "3 points", "5"]] },
      {
        t: "list",
        items: [
          "Seuls les équipements dont une configuration a été collectée sont notés.",
          "Les vulnérabilités (CVE) n'entrent pas dans ce score : elles sont suivies séparément.",
          "Le score d'un site est la moyenne des scores de ses équipements.",
        ],
      },
      { t: "warn", text: "Le score ne change qu'après une NOUVELLE collecte : si vous corrigez un équipement, relancez une collecte ciblée." },
    ],
  },
  {
    id: "standards",
    part: "usage",
    title: "Standards par type",
    intro: "Configuration de référence attendue par famille d'équipement (cœur, distribution, accès, PoE) et alignement sur les référentiels normatifs CIS, ANSSI et ISO 27001.",
    blocks: [
      { t: "p", text: "Pour chaque type d'équipement : règles applicables, modèle de durcissement rattaché aux référentiels CIS / ANSSI / ISO 27001 et écart de chaque équipement par rapport à son standard (les plus éloignés en premier)." },
    ],
  },
  {
    id: "securite-l2",
    part: "usage",
    title: "Hygiène & sécurité L2",
    intro: "Audit dédié à la couche 2 : Spanning Tree (STP), BPDU Guard, configuration des trunks, usage du VLAN 1 et détection d'anomalies L2.",
    blocks: [
      {
        t: "list",
        items: [
          "Contrôle de la topologie Spanning Tree (pont racine, modes STP/RSTP) et de la protection des ports d'accès (BPDU Guard, PortFast).",
          "Vérification des liens trunks (VLAN autorisés, VLAN natif) et repérage de l'utilisation résiduelle du VLAN 1.",
          "Signalement des anomalies couche 2 issues des configurations et tables collectées afin de prévenir les boucles et expositions internes.",
        ],
      },
    ],
  },
  {
    id: "resilience",
    part: "usage",
    title: "Résilience & points uniques de défaillance (SPOF)",
    intro: "Identification des points uniques de défaillance (SPOF) par site et simulation d'impact en cas de perte d'un équipement ou d'un lien.",
    blocks: [
      {
        t: "list",
        items: [
          "Cartographie des SPOF détectés par site : équipement cœur non redondé, lien uplink unique, alimentation ou accès WAN sans secours.",
          "Simulation d'impact (« what-if ») : estimation des équipements et services isolés en cas de défaillance d'un nœud ou d'un lien précis.",
          "Priorisation des investissements de redondance à partir de la topologie observée et de la confiance du site.",
        ],
      },
      { t: "note", text: "La fiabilité d'une simulation d'impact dépend directement de la couverture topologique du site : sur un site LIMITED ou UNKNOWN, certains liens de secours peuvent ne pas être encore découverts." },
    ],
  },
  {
    id: "vulnerabilites",
    part: "usage",
    title: "Vulnérabilités (CVE)",
    intro: "Croisement des versions logicielles collectées avec la base Cisco PSIRT.",
    blocks: [
      { t: "p", text: "La page liste les CVE actives (CVSS ≥ 7 par défaut, réglable dans Paramètres) avec les équipements les plus exposés. L'applicabilité détaillée par équipement figure dans l'assurance du site." },
      {
        t: "table",
        head: ["Applicabilité", "Sens"],
        rows: [
          ["Confirmée", "La version et la condition d'exposition sont établies par la preuve : risque de sécurité avéré."],
          ["Possible", "Pourrait s'appliquer, applicabilité non établie : ce n'est PAS un risque confirmé."],
          ["Non applicable", "Écartée par la preuve."],
          ["Inconnue", "Preuve insuffisante."],
        ],
      },
      { t: "note", text: "La correction passe en général par une mise à niveau. À défaut : ACL de gestion, désactivation des services exposés, segmentation." },
    ],
  },
  {
    id: "veille",
    part: "usage",
    title: "Veille externe constructeurs & menaces",
    intro: "Suivi centralisé des bulletins constructeurs (Fortinet, Cisco), du catalogue CISA KEV et des scores EPSS, confrontés automatiquement au parc observé.",
    blocks: [
      {
        t: "list",
        items: [
          "Agrégation des avis de sécurité constructeurs (PSIRT Cisco, Fortinet) enrichis par l'exploitation avérée (CISA KEV) et la probabilité d'exploitation (EPSS).",
          "Confrontation factuelle au parc collecté : seuls les équipements dont la plateforme ou la version correspond sont mis en regard du bulletin.",
          "Priorisation combinée avec la criticité métier déclarée afin de concentrer les mises à jour sur les actifs les plus exposés.",
        ],
      },
    ],
  },
  {
    id: "criticite",
    part: "usage",
    title: "Criticité métier (Veille externe)",
    intro: "Déclaration de l'impact métier par site ou par équipement afin de pondérer et prioriser les bulletins de veille externe.",
    blocks: [
      {
        t: "list",
        items: [
          "Attribution d'un niveau de criticité métier par site ou par équipement (siège, agence stratégique, équipement cœur ou pare-feu exposé).",
          "Croisement direct avec la veille externe (/veille) pour faire remonter en tête les bulletins qui touchent les actifs les plus sensibles.",
          "Traçabilité des niveaux déclarés et révision à tout moment selon l'évolution des priorités de l'entreprise.",
        ],
      },
    ],
  },
  {
    id: "fortigate",
    part: "usage",
    title: "FortiGate",
    intro: "Analyse des politiques de pare-feu.",
    blocks: [
      { t: "p", text: "NAICA lit les règles (API FortiOS ou fichier exporté) et signale les politiques trop permissives, inutilisées ou mal ordonnées. Les identifiants se règlent dans Paramètres → FortiGate (administrateur)." },
    ],
  },
  {
    id: "cycle-de-vie",
    part: "usage",
    title: "Cycle de vie et renouvellement",
    intro: "Anticiper les remplacements à partir des jalons constructeur et d'un score transparent sur 100 points décomposé en 7 composantes factuelles.",
    blocks: [
      { t: "p", text: "La vue /cycle-de-vie classe chaque équipement par horizon de renouvellement : Immédiat, 0–6 mois, 6–12 mois, 12–24 mois ou À surveiller. Le score (0 à 100) additionne sept composantes factuelles visibles, sans boîte noire :" },
      {
        t: "table",
        head: ["Composante", "Poids max", "Source factuelle"],
        rows: [
          ["Cycle de vie matériel", "30 pts", "Jalons constructeur (EoS / EoL / LDoS confirmés ou déclarés)."],
          ["Exposition aux vulnérabilités", "24 pts", "CVE applicables (confirmées / possibles) issues du croisement PSIRT."],
          ["Cycle de vie logiciel", "18 pts", "Jalons du train logiciel (fin de maintenance / support sécurité)."],
          ["Rôle réseau", "10 pts", "Criticité du rôle déclaré dans l'inventaire (cœur, pare-feu, distribution, accès…)."],
          ["Redondance observée", "6 pts", "Présence ou absence de redondance observée sur le site."],
          ["Historique de pannes (90 j)", "6 pts", "Incidents et indisponibilités mesurés sur les 90 derniers jours."],
          ["Supportabilité logicielle", "6 pts", "Disponibilité d'une release corrigée et encore supportée."],
        ],
      },
      { t: "p", text: "Cliquez sur un équipement pour ouvrir sa fiche pleine page /cycle-de-vie/[hostname] en deux colonnes : identité matérielle/logicielle et barres de progression des 7 composantes à gauche ; état en direct (joignabilité, conformité, CVE actives) et jalons EoS/EoL avec justification à droite." },
      { t: "warn", text: "Aucune date n'est déduite d'un âge ou d'une version : un jalon constructeur absent reste « inconnu » et ajoute 0 point. Lorsqu'une composante matérielle manque, NAICA affiche une plage de score et le drapeau « Priorité potentiellement sous-estimée »." },
      { t: "note", text: "La date de mise en service se saisit sur la fiche de l'équipement ; la collecte ne l'écrase jamais." },
    ],
  },
  {
    id: "couverture",
    part: "usage",
    title: "Couverture & validation",
    intro: "Ce que NAICA connaît d'un site, et ce qu'il lui manque pour conclure.",
    blocks: [
      {
        t: "list",
        items: [
          "Score de couverture par site et par composant (rapport connu / attendu).",
          "Couches de découverte : source de preuve, accès requis, statut, lacunes.",
          "Lacunes de connaissance : limites documentées de l'analyse (ni alertes, ni non-conformités), avec ce qu'il faut faire pour les lever.",
          "Sessions de découverte en lecture seule (opérateur) : elles exécutent des commandes de consultation uniquement.",
        ],
      },
    ],
  },
  {
    id: "derive",
    part: "usage",
    title: "Dérive d'inventaire & topologie",
    intro: "Détection des écarts entre l'inventaire déclaré et les équipements ou liens réellement découverts, avec propositions soumises à validation administrateur.",
    blocks: [
      {
        t: "list",
        items: [
          "Mise en évidence des équipements découverts (CDP/LLDP, ARP, tables MAC) absents de l'inventaire déclaré, ainsi que des équipements déclarés jamais observés.",
          "Comparaison entre les liens topologiques attendus et les voisinages réellement collectés.",
          "Gouvernance stricte : chaque proposition de réconciliation (ajout, rattachement ou retrait) doit être explicitement validée par un administrateur avant de modifier l'inventaire.",
        ],
      },
    ],
  },
  {
    id: "traitements",
    part: "usage",
    title: "Traitements",
    intro: "Un traitement est un plan de correction préparé et contrôlé par NAICA. Il n'est jamais appliqué automatiquement.",
    blocks: [
      {
        t: "table",
        head: ["Pilier", "Rôle"],
        rows: [
          ["Contrôle déterministe", "Prérequis, bloqueurs, verrou d'exécution : calculés par le code."],
          ["Explication IA", "Aide consultative, étiquetée et facultative."],
          ["Décision humaine", "Approbation explicite dans une fenêtre de changement. Aucune application live."],
        ],
      },
      { t: "p", text: "Un traitement « bloqué » indique pourquoi : prérequis inconnu (preuve à rafraîchir), prérequis non satisfait, paramètre ouvert à renseigner, identité de l'équipement non confirmée, preuve obsolète ou équipement injoignable." },
      { t: "warn", text: "L'application d'une configuration sur un équipement réel est verrouillée par défaut (NAICA_LIVE_CONFIG_APPLY_ENABLED). Seule la simulation (dry-run) est disponible, quel que soit votre rôle." },
    ],
  },
  {
    id: "tickets",
    part: "usage",
    title: "Tickets Helpdesk",
    intro: "NAICA transmet les tickets par courriel au collecteur GLPI (Mail-to-Ticket). Il n'existe aucune API GLPI : NAICA ne reçoit aucun numéro de ticket et ne peut pas clôturer un ticket GLPI.",
    blocks: [
      {
        t: "table",
        head: ["Notion", "Ce qu'elle veut dire"],
        rows: [
          ["Référence locale", "Identifiant NAICA (tck-…). C'est la seule référence que NAICA connaît."],
          ["Livraison", "En file, envoyé au collecteur, échoué (avec motif et nombre de tentatives). « Envoyé » = remis au collecteur, pas « créé dans GLPI »."],
          ["État local", "Ouvert → rétablissement observé → résolu localement. États propres à NAICA ; GLPI n'est ni lu ni modifié."],
          ["Réf. externe GLPI", "« Non disponible (aucun retour GLPI) » tant qu'aucun retour réel n'existe."],
        ],
      },
      {
        t: "list",
        items: [
          "Création manuelle (opérateur) depuis la fiche d'une alerte ou d'un incident. Si un ticket existe déjà, la fiche le montre ; « Créer un ticket supplémentaire » est une action explicite.",
          "Déduplication : un ticket par alerte ou incident et par cycle de vie ; deux clics donnent un seul ticket et un seul courriel. Un rétablissement suivi d'une nouvelle panne ouvre un nouveau cycle.",
          "Échec de livraison : le motif s'affiche, les nouvelles tentatives automatiques sont bornées (4 par défaut), « Relancer l'envoi » est disponible.",
          "Création automatique : désactivée par défaut (voir le guide de l'administrateur).",
        ],
      },
      { t: "warn", text: "« Résolu localement » signifie que NAICA a observé le rétablissement. Le ticket doit être clos par le Helpdesk dans GLPI." },
    ],
  },
  {
    id: "rapports",
    part: "usage",
    title: "Rapports",
    intro: "Quatre rapports selon le public, plus le rapport d'activité historique.",
    blocks: [
      {
        t: "table",
        head: ["Public", "Contenu"],
        rows: [
          ["Opérateur", "Prochaines actions, incidents et alertes à traiter, envois en échec, traitements bloqués, preuves obsolètes, lacunes, changements récents, équipements à vérifier."],
          ["Responsable IT", "Santé des sites, incidents, WAN, conformité, applicabilité CVE, cycle de vie, backlog de traitements, tickets, couverture, évolution."],
          ["Direction", "Synthèse courte : sites à surveiller, risques critiques, risques de sécurité confirmés, exposition cycle de vie, actions en attente, zones sans preuve suffisante. Pas de détail technique."],
          ["Auditeur", "Provenance détaillée, confiance et couverture, contrôles PASS / FAIL / UNKNOWN, exceptions acceptées, références de preuve, piste d'audit, sections générées par IA déclarées."],
        ],
      },
      {
        t: "list",
        items: [
          "Chaque rapport indique sa provenance : date de génération, coupure des données, périmètre, fraîcheur des preuves (fraîches / obsolètes / inconnues) et limites connues.",
          "La comparaison avec la période précédente n'apparaît que si l'historique persisté la permet ; sinon le rapport dit « comparaison indisponible ».",
          "La synthèse déterministe est toujours présente. Une synthèse IA est facultative et étiquetée « Analyse générée par IA — informative, non autoritaire » ; si elle cite un chiffre absent des faits, elle est rejetée.",
          "Formats : HTML et PDF (repli HTML si le PDF est impossible). Générer un rapport demande le rôle opérateur.",
        ],
      },
      { t: "note", text: "L'option « Activité » conserve le rapport d'activité historique, avec envoi par courriel et ticket GLPI. Les rapports par public ne créent jamais de ticket GLPI." },
    ],
  },
  {
    id: "collectes",
    part: "usage",
    title: "Collectes",
    minRole: "operator",
    intro: "Récupération des configurations et des données des équipements.",
    blocks: [
      { t: "steps", items: ["Ouvrez la page Collectes.", "Choisissez la cible : tout le parc, un site ou un équipement.", "Lancez la collecte et suivez le journal."] },
      { t: "p", text: "Une collecte se connecte à chaque équipement (SSH ou Telnet, directement ou via un rebond), récupère la configuration et des commandes de consultation, détecte les dérives par rapport à la précédente, puis relance l'analyse de conformité. Une configuration identique n'est pas ré-enregistrée (empreinte)." },
      { t: "warn", text: "Le ping dit si l'équipement est en ligne ; la collecte dit si sa console est joignable. Un échec de collecte laisse l'équipement « en ligne » s'il répond au ping : ce n'est pas une panne d'alimentation." },
    ],
  },
  {
    id: "mise-en-service",
    part: "usage",
    title: "Mise en service (Commissioning)",
    intro: "Déclaration structurée des nouveaux sites et de leurs accès opérateurs afin d'intégrer proprement une agence dans la supervision NAICA.",
    blocks: [
      {
        t: "steps",
        items: [
          "Renseignez les informations du nouveau site (identifiant, libellé, localisation et périmètre attendu).",
          "Déclarez les opérateurs WAN raccordés (MTN, Orange…) et les équipements initiaux à superviser.",
          "Vérifiez la complétude du dossier de mise en service puis lancez la première collecte de validation pour établir la référence du site.",
        ],
      },
    ],
  },
  {
    id: "serveurs",
    part: "usage",
    title: "Serveurs",
    intro: "Vue dédiée aux serveurs supervisés.",
    blocks: [
      { t: "p", text: "Compteurs en ligne / hors ligne (ping), console fermée et métriques SNMP actives, avec une carte par serveur." },
    ],
  },
  {
    id: "assistant",
    part: "usage",
    title: "Assistant IA",
    intro: "Assistant conversationnel qui s'appuie d'abord sur les données de NAICA.",
    blocks: [
      { t: "p", text: "Posez vos questions en langage naturel. Tapez « @ » puis le début d'un nom pour cibler un équipement : l'assistant reçoit alors son état courant. Les conversations sont conservées par utilisateur. Une analyse complète peut prendre une à deux minutes." },
      { t: "note", text: "Les réponses d'IA sont étiquetées et informatives. Voir « Transparence de l'IA »." },
    ],
  },
  {
    id: "parametres",
    part: "usage",
    title: "Paramètres et utilisateurs",
    minRole: "admin",
    intro: "Réservés aux administrateurs.",
    blocks: [
      {
        t: "list",
        items: [
          "Assistant IA : activation, URL de base (le mode local ou distant s'affiche), modèle, clé d'API.",
          "Collecte : intervalles de collecte et SNMP, connexions en parallèle.",
          "Planification : collecte automatique, heure du rapport quotidien.",
          "Vulnérabilités : CVSS minimum.",
          "FortiGate : activation, port, utilisateur, mot de passe.",
          "Notifications e-mail : serveur SMTP, port, TLS, expéditeur, liste de destinataires (la même liste alimente les destinataires critiques, journaliers et hebdomadaires).",
          "Utilisateurs : créer un compte, changer un rôle, réinitialiser un mot de passe, supprimer.",
        ],
      },
      { t: "note", text: "Les secrets laissés vides ne sont pas modifiés ; ils sont chiffrés dans le coffre et jamais réaffichés. Les autres réglages sont dans le fichier de configuration du serveur : voir « Guide de l'administrateur »." },
    ],
  },

  /* =============================== GUIDE DE L'OPÉRATEUR =============================== */
  {
    id: "op-alerte",
    part: "operator",
    minRole: "operator",
    title: "Examiner une alerte",
    intro: "Ordre conseillé pour ne pas agir à l'aveugle.",
    blocks: [
      {
        t: "steps",
        items: [
          "Ouvrez Alertes ; filtrez par site ou gravité ; ouvrez le panneau d'une alerte (« Examiner les preuves et l'audit »).",
          "Lisez d'abord la preuve : état, fraîcheur et confiance du site. Une preuve obsolète ou un site LIMITED/UNKNOWN invite à relancer une collecte avant de conclure.",
          "Regardez l'incident rattaché, le rayon d'impact et les changements corrélés : l'alerte est-elle un symptôme d'autre chose ?",
          "Au besoin, demandez « Approfondir avec l'IA » : vous obtenez une explication étiquetée et la liste des vérifications en lecture seule proposées.",
          "Acquittez pour signaler la prise en charge ; traitez ; puis résolvez avec le motif exact.",
        ],
      },
      { t: "note", text: "Résoudre exige un motif : corrigé, non observé, exception formellement approuvée, faux positif prouvé ou mesure compensatoire. Il est inscrit au journal d'audit et n'est pas modifiable." },
    ],
  },
  {
    id: "op-ack-suppress",
    part: "operator",
    minRole: "operator",
    title: "Acquitter, mettre en sourdine, résoudre, rouvrir",
    blocks: [
      {
        t: "table",
        head: ["Action", "Quand", "Effet"],
        rows: [
          ["Acquitter", "Vous prenez l'alerte en charge.", "Reste active, tracée. « Tout acquitter » agit sur les filtres courants après confirmation."],
          ["Mettre en sourdine", "Maintenance planifiée, changement prévu, symptôme d'une autre panne, preuve connue obsolète.", "Masquée pour 2 h à 72 h avec un motif ; non supprimée du journal."],
          ["Résoudre", "La condition est corrigée ou écartée.", "Fermée avec motif. Si la condition réapparaît, l'alerte est rouverte."],
          ["Rouvrir", "Résolue trop tôt.", "Retour à l'état ouvert, tracé."],
        ],
      },
      { t: "warn", text: "Une alerte « résolue faute de preuve » n'existe pas : si la preuve manque, NAICA ne la résout pas silencieusement." },
    ],
  },
  {
    id: "op-incident",
    part: "operator",
    minRole: "operator",
    title: "Examiner un incident",
    blocks: [
      {
        t: "steps",
        items: [
          "Ouvrez Incidents puis la fiche. Lisez le périmètre touché et l'équipement principal concerné.",
          "Vérifiez l'état de la corrélation : confirmée, candidate, possible ou indéterminée. Une cause candidate est une hypothèse à vérifier, pas un diagnostic.",
          "Parcourez la chronologie de preuves et les alertes rattachées.",
          "Ouvrez ou consultez le ticket (voir ci-dessous).",
          "Une fois le rétablissement confirmé, résolvez l'incident en notant l'action corrective.",
        ],
      },
    ],
  },
  {
    id: "op-ticket",
    part: "operator",
    minRole: "operator",
    title: "Créer ou relancer un ticket",
    blocks: [
      {
        t: "steps",
        items: [
          "Sur la fiche d'une alerte ou d'un incident, regardez d'abord le bloc Tickets : un ticket existe peut-être déjà.",
          "Sinon, cliquez sur « Créer un ticket Helpdesk ». Le message de résultat est honnête : « remis au collecteur » (et non « créé dans GLPI »), « livraison échouée » ou « ticket existant ».",
          "Si la livraison a échoué, lisez le motif (destinataire absent, SMTP refusé…) puis « Relancer l'envoi ».",
          "Pour plus de détail, dépliez le ticket : destinataire, fournisseur et sa certitude, état local, tentatives, objet.",
        ],
      },
      { t: "warn", text: "Si l'interface répond « aucun destinataire de ticket configuré », ce n'est pas votre erreur : un administrateur doit configurer le destinataire. Rien n'a été envoyé." },
      { t: "note", text: "« Créer un ticket supplémentaire » n'est à utiliser que si un second ticket est réellement voulu." },
    ],
  },
  {
    id: "op-wan-fournisseur",
    part: "operator",
    minRole: "operator",
    title: "Comprendre le fournisseur WAN d'un ticket",
    intro: "Le ticket indique le fournisseur (MTN ou Orange) avec sa provenance, car elle conditionne le routage vers la bonne file Helpdesk.",
    blocks: [
      {
        t: "table",
        head: ["Provenance", "Certitude", "Lecture"],
        rows: [
          ["Déclaré (configured)", "100 %", "Lien déclaré dans « Gérer les liens » : fiable."],
          ["Collecteur (collector)", "90 %", "Remonté par la collecte FortiGate."],
          ["Alias normalisé", "70 %", "Déduit du nom d'un alias connu (mtn, orange…)."],
          ["Heuristique", "50 %", "Inférence : vérifiez avant de relancer l'opérateur."],
          ["Inconnu", "0 %", "Le ticket part vers la file Helpdesk générique."],
        ],
      },
      { t: "note", text: "Plusieurs fournisseurs concernés ou un fournisseur inconnu vont à la file générique. Une inférence heuristique reste indiquée comme telle dans le ticket." },
    ],
  },
  {
    id: "op-preuve",
    part: "operator",
    minRole: "operator",
    title: "Preuves obsolètes et sites à connaissance restreinte",
    blocks: [
      {
        t: "list",
        items: [
          "Preuve obsolète (> 48 h) : le statut affiché est prudent (un contrôle conforme devient inconnu). Action : relancer une collecte ciblée sur l'équipement ou le site, puis relire.",
          "Site LIMITED : NAICA ne connaît qu'une partie de l'infrastructure. Action : consulter Couverture & validation, lever les lacunes (accès, commandes manquantes), puis relancer une découverte lecture seule.",
          "Site UNKNOWN : même démarche ; aucune conclusion d'absence de problème n'est possible.",
          "Équipement « jamais mesuré » : vérifier l'inventaire et l'accès avant d'en tirer une conclusion.",
        ],
      },
    ],
  },
  {
    id: "op-ia",
    part: "operator",
    minRole: "operator",
    title: "Utiliser l'explication IA",
    blocks: [
      {
        t: "steps",
        items: [
          "Depuis une fiche d'alerte, d'incident ou de conformité, lisez d'abord l'explication déterministe affichée par défaut.",
          "Cliquez sur « Approfondir avec l'IA » si vous voulez un texte plus détaillé. Ouvrez « Faits stricts fournis au moteur » pour voir exactement ce qui lui est transmis.",
          "Lisez le bandeau : « Analyse générée par IA — informative, non autoritaire », le modèle et le mode (local ou distant).",
          "Si l'IA est indisponible, l'explication déterministe reste affichée avec la raison : vous ne perdez rien.",
        ],
      },
      { t: "warn", text: "Ne confirmez jamais une cause ou n'agissez jamais sur la seule foi d'un texte d'IA. Vérifiez avec les preuves et les diagnostics en lecture seule proposés." },
    ],
  },
  {
    id: "op-traitement",
    part: "operator",
    minRole: "operator",
    title: "Lire les bloqueurs d'un traitement",
    blocks: [
      {
        t: "table",
        head: ["Bloqueur affiché", "Que faire"],
        rows: [
          ["Prérequis inconnu (validation fraîche requise)", "Collecter la preuve manquante puis relire le traitement."],
          ["Prérequis non satisfait", "Corriger la condition (par exemple activer l'accès SSH) avant le changement."],
          ["Paramètres ouverts non renseignés", "Renseigner les paramètres demandés par le plan."],
          ["Identité de l'équipement non confirmée", "Établir le modèle exact par preuve matérielle (collecte)."],
          ["Preuve obsolète ou équipement injoignable", "Rétablir l'accès, relancer une collecte."],
        ],
      },
      { t: "note", text: "Même un traitement « prêt » n'est jamais appliqué par NAICA en direct. Il sert à préparer une décision et un changement formel." },
    ],
  },

  /* =============================== GUIDE DE L'ADMINISTRATEUR =============================== */
  {
    id: "adm-config",
    part: "admin",
    minRole: "admin",
    title: "Où se règle quoi",
    intro: "Certains réglages sont dans Paramètres ; d'autres sont volontairement dans le fichier de configuration du serveur (config/settings.yaml, non versionné) ou dans l'environnement du processus.",
    blocks: [
      {
        t: "table",
        head: ["Réglage", "Où"],
        rows: [
          ["IA, collecte, SMTP, destinataires, CVSS, FortiGate", "Page Paramètres (administrateur)"],
          ["Utilisateurs et rôles", "Page Utilisateurs"],
          ["Teams, billetterie, routage MTN/Orange, création automatique, seuils WAN, rapports planifiés par public", "settings.yaml"],
          ["Mode de livraison des tickets / notifications (réel ou simulé)", "Variables NAICA_TICKETING_DELIVERY / NAICA_NOTIFICATIONS_DELIVERY"],
          ["Destinataire GLPI", "NAICA_GLPI_TICKET_EMAIL, ticketing.routing, ticketing.recipient ou notifications.glpi.ticket_email"],
          ["Verrou d'application de configuration live", "Variable NAICA_LIVE_CONFIG_APPLY_ENABLED (jamais dans settings.yaml)"],
        ],
      },
      { t: "note", text: "Le fichier settings.yaml est modifiable via l'API de paramètres pour certaines sections ; c'est pourquoi le verrou de sécurité live n'y est pas lisible. Après modification du fichier, redémarrez le service." },
    ],
  },
  {
    id: "adm-users",
    part: "admin",
    minRole: "admin",
    title: "Utilisateurs et rôles",
    blocks: [
      { t: "p", text: "Page Utilisateurs : créer un compte (identifiant, mot de passe, rôle), changer un rôle, réinitialiser un mot de passe, supprimer. Trois rôles : lecteur, opérateur, administrateur (voir Prise en main)." },
      { t: "warn", text: "Changez le mot de passe du compte administrateur initial dès la première connexion. Les changements de mot de passe sont inscrits au journal d'audit." },
    ],
  },
  {
    id: "adm-ia",
    part: "admin",
    minRole: "admin",
    title: "Fournisseur IA : local ou distant",
    blocks: [
      { t: "p", text: "Dans Paramètres → Assistant IA, l'URL de base détermine le mode. Hôte local ou du réseau privé (localhost, host.docker.internal, adresses 10.x, 172.16–31.x, 192.168.x, noms .local/.lan/.internal) : mode LOCAL. Tout autre hôte (par exemple https://ollama.com) : mode DISTANT." },
      { t: "warn", text: "En mode DISTANT, le contexte NAICA (noms d'équipements, IP, constats), secrets et configurations expurgés, quitte le réseau local. Ne présentez jamais ce mode comme « local »." },
      { t: "p", text: "L'état courant est exposé par GET /api/v1/ai/status (mode, modèle, hôte, expurgation active — jamais la clé). Une URL illisible est traitée comme distante." },
    ],
  },
  {
    id: "adm-mail",
    part: "admin",
    minRole: "admin",
    title: "SMTP, Teams et politiques de notification",
    blocks: [
      { t: "p", text: "SMTP et destinataires se règlent dans Paramètres. Teams se règle dans settings.yaml : notifications.teams.webhook_url, enabled (false par défaut), min_severity." },
      { t: "p", text: "Les notifications suivent les transitions canoniques (alerte ouverte, rouverte ou résolue ; incident ouvert, mis à jour ou résolu) selon des politiques. Trois politiques sont semées par défaut :" },
      {
        t: "table",
        head: ["Politique", "Périmètre", "Canaux", "Événements", "Déduplication"],
        rows: [
          ["Coupure liens WAN / fournisseurs", "wan_link, gravité ≥ HAUTE", "mail + Teams", "Incident ouvert / résolu", "30 min"],
          ["Isolement de site / cœur de réseau", "reachability, gravité CRITIQUE", "mail + Teams", "Incident ouvert / résolu", "15 min"],
          ["Vulnérabilités & écarts critiques", "gravité CRITIQUE", "mail", "Alerte ouverte / rouverte", "60 min"],
        ],
      },
      {
        t: "list",
        items: [
          "Heures de silence : 22 h 00 → 06 h 00 ; les politiques WAN et d'isolement les outrepassent, la politique « critiques » non.",
          "Chaque envoi (réussi, échoué, simulé) est inscrit au journal d'audit des notifications ; les échecs sont réessayés de façon bornée.",
          "Les politiques sont consultables (GET /api/v1/notifications/policies) ; cette version ne propose pas d'écran ni d'API pour les modifier.",
        ],
      },
    ],
  },
  {
    id: "adm-glpi",
    part: "admin",
    minRole: "admin",
    title: "GLPI : collecteur de courriel, routage et création automatique",
    blocks: [
      { t: "p", text: "Le Helpdesk est joint par courriel : le destinataire est celui du collecteur GLPI (Mail-to-Ticket). Ordre de résolution : NAICA_GLPI_TICKET_EMAIL, puis ticketing.routing[fournisseur], puis ticketing.recipient, puis notifications.glpi.ticket_email. Aucune adresse n'est présumée : sans destinataire, la création de ticket est refusée (HTTP 422) et rien n'est envoyé." },
      { t: "code", text: "ticketing:\n  enabled: true\n  delivery_mode: smtp        # smtp | mock (déploiement)\n  recipient: ''              # file générique (fournisseur inconnu ou multiple)\n  routing: {}                # {MTN: 'noc-mtn@exemple.tld', Orange: 'noc-orange@exemple.tld'}\n  max_attempts: 4\n  followup_on_resolution: false\n  auto_create:\n    enabled: false           # désactivé par défaut\n    allowed_types: [wan_incident]   # wan_incident | site_outage\n    allow_candidate: false\n    allow_limited_sites: false" },
      {
        t: "list",
        items: [
          "Routage MTN / Orange : par fournisseur, depuis le champ structuré de l'observation WAN. Inconnu ou multiple → destinataire générique.",
          "Création automatique (ticketing.auto_create) : désactivée par défaut ; n'agit que sur un incident ouvert, d'un type autorisé, avec corrélation confirmée (sauf allow_candidate) et site assez connu (sauf allow_limited_sites).",
          "Message de suivi à la résolution locale (followup_on_resolution) : un courriel marqué, ce n'est PAS une clôture GLPI.",
          "notifications.glpi.auto_ticket_monthly : ticket automatique du rapport d'activité mensuel historique, désactivé par défaut. Les rapports par public ne créent jamais de ticket.",
        ],
      },
      { t: "warn", text: "Un courriel remis au collecteur ne prouve pas que GLPI a créé le ticket : le canal par courriel n'en renvoie aucune confirmation. À valider de bout en bout sur le réseau CFAO." },
    ],
  },
  {
    id: "adm-wan",
    part: "admin",
    minRole: "admin",
    title: "Seuils WAN (hystérésis)",
    blocks: [
      {
        t: "code",
        text: "operational:\n  wan:\n    down_confirm_observations: 2\n    up_confirm_observations: 2\n    degraded_confirm_observations: 3\n    alert_on_degraded: false\n    auto_resolve_on_recovery: true",
      },
      { t: "p", text: "Une panne, un rétablissement ou une dégradation n'est confirmé qu'après ce nombre d'observations consécutives. Augmenter les valeurs réduit le bruit mais retarde la détection (délai ≈ valeur × schedule.wan_probe_minutes). L'état est persisté : un redémarrage ne perd rien." },
      { t: "warn", text: "Les valeurs par défaut sont sûres hors ligne ; les seuils adaptés aux liaisons CFAO restent à valider sur le réseau réel." },
    ],
  },
  {
    id: "adm-maintenance",
    part: "admin",
    minRole: "admin",
    title: "Fenêtres de maintenance et exceptions",
    blocks: [
      { t: "list", items: [
        "Opérateur : mise en sourdine d'une alerte avec le motif « fenêtre de maintenance planifiée », de 2 h à 72 h.",
        "Moteur : les exceptions de conformité approuvées et les règles de maintenance actives (table alert_suppression_rules, portée flotte, site ou équipement) sont lues à chaque évaluation et placent les alertes concernées en sourdine.",
        "Limite de cette version : aucune page ni API ne crée de règle de maintenance par site ; seule la sourdine par alerte est disponible depuis l'interface.",
      ] },
    ],
  },
  {
    id: "adm-rapports",
    part: "admin",
    minRole: "admin",
    title: "Planification des rapports",
    blocks: [
      { t: "p", text: "Rapport d'activité historique (journalier, hebdomadaire, mensuel) : clés schedule.*_report_enabled / _time / _day et reports.<période>. Envoyé à notifications.mail.recipients_*. Inchangé." },
      { t: "p", text: "Rapports par public : désactivés par défaut, indépendants du précédent, configurés dans reports.scheduled_audiences." },
      { t: "code", text: "reports:\n  scheduled_audience_defaults:\n    recipients: []      # groupe générique explicite\n  scheduled_audiences:\n    management: {enabled: true, schedule: monthly, recipients: ['direction@exemple.tld'], sites: [], include_ai: false, format: pdf}" },
      {
        t: "list",
        items: [
          "Clés par public : operator, it_manager, management, auditor — enabled, schedule (daily | weekly | monthly), time, recipients, sites (vide = flotte), include_ai, format (pdf | html).",
          "Destinataires : liste du public, sinon groupe générique. Jamais de repli sur les listes historiques, sur l'expéditeur ou sur une adresse codée. Activé sans destinataire valide : rien n'est envoyé, l'erreur est journalisée (CONFIG_ERROR).",
          "Un seul envoi réussi par public et par période (protection contre les doublons, y compris après redémarrage). Un échec SMTP reste réessayable.",
          "Un échec d'un public (SMTP, génération, PDF) n'empêche pas les autres. Si le PDF est impossible, le HTML est joint. Si l'IA est indisponible, le rapport déterministe part quand même.",
        ],
      },
      { t: "note", text: "Les rapports planifiés par public n'ouvrent jamais de ticket GLPI. Les tickets d'incident opérationnel sont un autre mécanisme." },
    ],
  },
  {
    id: "adm-backup",
    part: "admin",
    minRole: "admin",
    title: "Sauvegarde et restauration",
    blocks: [
      { t: "p", text: "La sauvegarde utilise l'API de sauvegarde SQLite en ligne (compatible avec le mode WAL) et produit un manifeste avec empreintes SHA-256 et comptes de lignes par domaine ; elle ne modifie jamais la base source. La restauration vérifie les empreintes, l'intégrité SQLite, les clés étrangères et les comptes." },
      { t: "code", text: "python -c \"from pathlib import Path; from naica.operations.backup import create_rc_backup; print(create_rc_backup(Path('backend/data/naica.db'), Path('backups/rc_snapshot_AAAAMMJJ'), config_files=[Path('config/settings.yaml')]))\"" },
      { t: "p", text: "Procédure complète (restauration, retour arrière, mise à niveau) : docs/operations/runbook.md. Il n'y a pas d'écran de sauvegarde dans l'application." },
    ],
  },
  {
    id: "adm-live-lock",
    part: "admin",
    minRole: "admin",
    title: "Verrou d'application de configuration live",
    blocks: [
      { t: "p", text: "Par défaut, aucune écriture de configuration vers un équipement réel n'est possible : seul le dry-run existe. Le verrou est un réglage de déploiement (variable d'environnement NAICA_LIVE_CONFIG_APPLY_ENABLED) appliqué côté serveur au point de passage unique des jobs d'édition, revérifié à l'exécution et par l'API. Masquer un bouton n'est pas un contrôle de sécurité." },
      { t: "warn", text: "Ne levez pas ce verrou sans autorisation opérationnelle explicite et distincte (fenêtre de changement approuvée). L'interface traite toute capacité inconnue comme verrouillée." },
    ],
  },
  {
    id: "adm-scripts",
    part: "admin",
    minRole: "admin",
    title: "Scripts d'administration",
    intro: "À lancer côté serveur, dans le conteneur backend.",
    blocks: [
      { t: "p", text: "Activer LLDP sur les switches (pour que points d'accès, téléphones et imprimantes remontent avec leur nom) :" },
      { t: "code", text: "docker compose -f docker-compose.prod.yml exec backend python scripts/enable_lldp.py\ndocker compose -f docker-compose.prod.yml exec backend python scripts/enable_lldp.py --apply" },
      { t: "p", text: "Activer l'export NetFlow vers NAICA :" },
      { t: "code", text: "docker compose -f docker-compose.prod.yml exec backend python scripts/enable_flow_export.py --naica-ip <ip-naica>\ndocker compose -f docker-compose.prod.yml exec backend python scripts/enable_flow_export.py --naica-ip <ip-naica> --apply --hosts <equipement>" },
      { t: "note", text: "Simulation par défaut : sans --apply, rien n'est écrit. Toute écriture réelle reste soumise au verrou d'application live." },
    ],
  },

  /* =============================== RÉFÉRENCE =============================== */
  {
    id: "ia-transparence",
    part: "reference",
    title: "Transparence de l'IA",
    intro: "L'IA de NAICA explique, elle ne décide pas. Elle n'est jamais nécessaire au fonctionnement.",
    blocks: [
      {
        t: "list",
        items: [
          "Consultative : l'IA n'écrit rien. Elle ne modifie ni l'état, ni la priorité, ni la sévérité, ni l'éligibilité d'une alerte ou d'un incident, ni la création ou la priorité d'un ticket, ni le routage fournisseur, ni l'approbation d'un traitement. Ces décisions viennent de faits structurés et de politiques déterministes.",
          "Local ou distant : selon l'URL configurée. En mode local, rien ne quitte le réseau. En mode distant, le contexte envoyé (secrets et configurations expurgés) quitte le réseau ; le mode est affiché à l'administrateur dans Paramètres et sur chaque texte d'IA.",
          "Données fournies : les explications d'alertes et d'incidents ne reçoivent que des faits structurés (priorité et composantes, preuve et fraîcheur, périmètre, fournisseur WAN avec provenance), jamais d'extrait de configuration. « Faits stricts fournis au moteur » les liste. L'assistant reçoit, pour un équipement ciblé par « @ », son état courant après expurgation.",
          "Repli : si l'IA est désactivée, injoignable ou muette, NAICA affiche l'explication déterministe et dit pourquoi l'IA n'a pas été utilisée. Aucun écran, rapport ou envoi planifié ne dépend de la disponibilité de l'IA.",
          "Étiquetage : tout texte produit par un modèle porte « Analyse générée par IA — informative, non autoritaire », le modèle et le mode. Un texte déterministe n'est jamais étiqueté IA.",
          "Ancrage : NAICA ne dispose pas de vérificateur de citations. Un texte d'IA est donc au mieux GROUNDING_NOT_VERIFIED : le contexte a été fourni au modèle, mais rien ne prouve que chaque affirmation en découle. Le badge « Ancre base (vérifié) » est réservé à un ancrage réellement validé et n'est pas affiché aujourd'hui.",
          "Rapports : une synthèse IA est facultative, placée après la synthèse déterministe, et rejetée si elle cite un nombre absent des faits.",
        ],
      },
    ],
  },
  {
    id: "glpi-limites",
    part: "reference",
    title: "Limites de l'intégration GLPI",
    intro: "Ce que NAICA fait avec GLPI, et ce qu'il ne fait pas.",
    blocks: [
      {
        t: "table",
        head: ["Capacité", "État"],
        rows: [
          ["GLPI_EMAIL_COLLECTOR", "true — NAICA envoie un courriel au collecteur Mail-to-Ticket."],
          ["GLPI_API_INTEGRATION", "false — aucune API GLPI : NAICA ne lit ni ne crée de ticket par API."],
          ["GLPI_EXTERNAL_CLOSURE_SYNC", "false — NAICA ne lit pas l'état GLPI et ne clôt aucun ticket GLPI."],
        ],
      },
      {
        t: "table",
        head: ["État local NAICA", "État externe GLPI"],
        rows: [
          ["Référence tck-… générée par NAICA", "Numéro GLPI : inconnu de NAICA (« non disponible »)."],
          ["Livraison « envoyé » : courriel remis au collecteur", "Création effective du ticket : non confirmée par le canal."],
          ["« Résolu localement » : rétablissement observé par NAICA", "Clôture : à faire par le Helpdesk dans GLPI."],
          ["Résolution d'un incident dans NAICA", "Aucun effet sur GLPI."],
        ],
      },
      { t: "warn", text: "Aucun rapport, écran ou courriel NAICA ne doit être lu comme « ticket clos dans GLPI »." },
    ],
  },
  {
    id: "depannage",
    part: "reference",
    title: "Dépannage",
    blocks: [
      {
        t: "table",
        head: ["Symptôme", "Cause probable et solution"],
        rows: [
          ["Un équipement ajouté reste « hors ligne »", "L'authentification échoue. Ouvrez sa fiche (crayon), vérifiez utilisateur et mot de passe, puis « Enregistrer & vérifier »."],
          ["Le score ne change pas après correction", "L'analyse se base sur la dernière configuration collectée : relancez une collecte ciblée."],
          ["Une carte du Centre d'action affiche zéro mais le site est LIMITED", "Absence d'alerte ≠ site sain : voir Couverture & validation."],
          ["Les courbes de trafic sont vides", "SNMP non activé ou pas encore passé pour cet équipement."],
          ["La page Flux est vide", "Aucun équipement n'exporte de NetFlow."],
          ["La page WAN est vide", "Aucune mesure FortiGate : « Sonder maintenant » (opérateur) ou attendre la sonde planifiée."],
          ["« Aucun destinataire de ticket configuré »", "Un administrateur doit définir le destinataire du collecteur GLPI."],
          ["Un ticket est « transmis » mais absent de GLPI", "Le canal par courriel ne confirme rien : vérifier le collecteur et les files côté Helpdesk."],
          ["Message « Session expirée »", "Reconnectez-vous : vous revenez sur la page où vous étiez. Aucune donnée n'est perdue côté serveur."],
          ["Message « Accès refusé »", "Votre rôle ne permet pas cette consultation ou cette action ; demandez les droits à un administrateur."],
          ["Message « Service NAICA momentanément indisponible » ou « délai dépassé »", "Le service ne répond pas : réessayez ; si cela persiste, prévenez un administrateur (le détail technique lui est réservé)."],
          ["Une carte ou un compteur affiche « — »", "« — » signifie non évalué : la source de la donnée est absente. Ce n'est ni zéro ni « sain »."],
          ["Un rapport planifié n'arrive pas", "Public activé ? Destinataires valides ? Consulter le journal du service (statut CONFIG_ERROR ou FAILED)."],
        ],
      },
    ],
  },
];

export function sectionsByPart(part: GuidePart): Section[] {
  return SECTIONS.filter((s) => s.part === part);
}

function blockText(b: Block): string {
  switch (b.t) {
    case "p":
    case "note":
    case "warn":
    case "code":
      return b.text;
    case "list":
    case "steps":
      return b.items.join(" ");
    case "table":
      return [b.head.join(" "), ...b.rows.map((r) => r.join(" "))].join("\n");
    case "image":
      return [b.alt, b.caption ?? ""].filter(Boolean).join(" ");
  }
}

/** Texte brut d'une section (recherche et tests). */
export function sectionText(s: Section): string {
  return `${s.title} ${s.intro ?? ""} ${s.blocks.map(blockText).join("\n")}`;
}
