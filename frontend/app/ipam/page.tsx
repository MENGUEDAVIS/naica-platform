import { AppShell } from "@/components/naica/app-shell";
import { IpamContent } from "@/components/naica/ipam";
export default function IpamPage() {
  return (
    <AppShell title="IPAM / Adressage" subtitle="Plan d'adressage — localiser une IP (VLAN, switch, port, MAC)">
      <IpamContent />
    </AppShell>
  );
}
