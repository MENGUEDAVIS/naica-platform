import type { DeviceKind } from "@/lib/api";

/**
 * Pictogrammes d'infrastructure (viewBox 24×24, trait `currentColor`).
 * Utilisables en HTML (`<DeviceIcon kind="core" className="size-5" />`) et dans un <svg>
 * de cartographie (`<DeviceIcon kind="core" x={…} y={…} size={28} />`).
 */
const P: Record<DeviceKind | "wan" | "endpoint", React.ReactNode> = {
  // mur de briques
  firewall: (
    <>
      <rect x="3" y="5" width="18" height="14" rx="1.5" />
      <path d="M3 9.7h18M3 14.3h18M9 5v4.7M15 9.7v4.6M9 14.3V19" />
    </>
  ),
  // cercle + 4 flèches
  router: (
    <>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M12 6.5v4M10.4 8 12 6.5 13.6 8M12 17.5v-4M10.4 16 12 17.5 13.6 16M6.5 12h4M8 10.4 6.5 12 8 13.6M17.5 12h-4M16 10.4 17.5 12 16 13.6" />
    </>
  ),
  // châssis haut : 3 tiroirs
  core: (
    <>
      <rect x="4" y="2.5" width="16" height="19" rx="2" />
      <path d="M4 8.8h16M4 15.2h16M7 5.6h.01M7 12h.01M7 18.4h.01M11 5.6h6M11 12h6M11 18.4h6" />
    </>
  ),
  // châssis moyen : 2 rangées de ports + flèches haut/bas
  distribution: (
    <>
      <rect x="3" y="6" width="18" height="12" rx="2" />
      <path d="M6.5 10h.01M9.5 10h.01M12.5 10h.01M15.5 10h.01M6.5 14h.01M9.5 14h.01M12.5 14h.01M15.5 14h.01" />
      <path d="M19 9.2v5.6M17.9 10.3 19 9.2l1.1 1.1" />
    </>
  ),
  // châssis fin : 1 rangée de ports
  access: (
    <>
      <rect x="2.5" y="9" width="19" height="6.5" rx="1.5" />
      <path d="M6 12.2h.01M8.6 12.2h.01M11.2 12.2h.01M13.8 12.2h.01M16.4 12.2h.01M19 12.2h.01" />
    </>
  ),
  server: (
    <>
      <rect x="4" y="3" width="16" height="7.5" rx="1.5" />
      <rect x="4" y="13.5" width="16" height="7.5" rx="1.5" />
      <path d="M7.5 6.75h.01M7.5 17.25h.01M11 6.75h6M11 17.25h6" />
    </>
  ),
  ap: (
    <>
      <path d="M4.5 9.5a10.5 10.5 0 0 1 15 0M7.7 12.7a6 6 0 0 1 8.6 0" />
      <circle cx="12" cy="15.6" r=".6" />
      <rect x="8" y="18" width="8" height="3" rx="1" />
    </>
  ),
  phone: (
    <>
      <rect x="7" y="2.5" width="10" height="19" rx="2" />
      <path d="M10 6h4M10 10h.01M12 10h.01M14 10h.01M10 13h.01M12 13h.01M14 13h.01M10 16h.01M12 16h.01M14 16h.01" />
    </>
  ),
  endpoint: (
    <>
      <rect x="3" y="4" width="18" height="12" rx="1.5" />
      <path d="M8 20h8M12 16v4" />
    </>
  ),
  unknown: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M9.6 9.6a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1.1.9-1.1 1.7M12 17h.01" />
    </>
  ),
  wan: <path d="M17.5 19a4.5 4.5 0 1 0-1.3-8.8A6 6 0 0 0 4.7 12.4 3.3 3.3 0 0 0 6.5 19z" />,
};

export const KIND_LABEL: Record<DeviceKind | "wan" | "endpoint", string> = {
  firewall: "Pare-feu",
  router: "Routeur",
  core: "Cœur",
  distribution: "Distribution",
  access: "Accès",
  server: "Serveur",
  ap: "Point d'accès",
  phone: "Téléphone IP",
  unknown: "Rôle non renseigné",
  wan: "WAN",
  endpoint: "Poste / terminal",
};

export function DeviceIcon({
  kind,
  size,
  x,
  y,
  className,
  strokeWidth = 1.5,
}: {
  kind: DeviceKind | "wan" | "endpoint";
  size?: number;
  x?: number;
  y?: number;
  className?: string;
  strokeWidth?: number;
}) {
  return (
    <svg
      x={x}
      y={y}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      {P[kind] ?? P.unknown}
    </svg>
  );
}
