/** Libelle equipement lisible (modele + IOS). */
export function formatDeviceIdentity(
  model?: string | null,
  osVersion?: string | null,
  identityLabel?: string | null
): string {
  if (identityLabel?.trim()) return identityLabel.trim();
  const m = (model ?? "").trim();
  const v = (osVersion ?? "").trim();
  const cleanModel = m.toLowerCase().startsWith("cisco ios") ? "" : m;
  if (cleanModel && v) return `${cleanModel} · IOS ${v}`;
  if (v) return `IOS ${v}`;
  if (cleanModel) return cleanModel;
  return "—";
}