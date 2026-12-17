import { AppShell } from "@/components/naica/app-shell";
import { UsersContent } from "@/components/naica/users";
export default function UtilisateursPage() {
  return (
    <AppShell title="Utilisateurs" subtitle="Comptes et rôles (RBAC)">
      <UsersContent />
    </AppShell>
  );
}
