/** Contexte de page transmis à l'assistant : il est écrit en clair dans la question, que l'utilisateur voit et peut modifier. */
export interface PageContext { label: string; prefix: string }

function decode(seg: string): string {
  try { return decodeURIComponent(seg); } catch { return seg; }
}

export function pageContext(pathname: string, selectedSite: string | null): PageContext | null {
  const [, section, id] = (pathname || "/").split("/");
  if (section === "device" && id) return { label: `Équipement ${decode(id)}`, prefix: `@${decode(id)} ` };
  if (section === "sites" && id) return { label: `Site ${decode(id)}`, prefix: `Site ${decode(id)} : ` };
  if (section === "incidents" && id) return { label: `Incident ${decode(id)}`, prefix: `Incident ${decode(id)} : ` };
  if (selectedSite) return { label: `Site ${selectedSite}`, prefix: `Site ${selectedSite} : ` };
  return null;
}
