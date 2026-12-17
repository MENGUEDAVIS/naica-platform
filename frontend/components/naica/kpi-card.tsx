import Link from "next/link";
import { cn } from "@/lib/utils";
import type { LucideIcon } from "lucide-react";

interface KpiCardProps {
  title: string;
  value: string | number;
  hint?: string;
  icon: LucideIcon;
  tone?: "default" | "danger" | "warning" | "success";
  href?: string;
}

const toneClasses: Record<NonNullable<KpiCardProps["tone"]>, string> = {
  default: "text-muted-foreground",
  danger: "text-red-500",
  warning: "text-amber-500",
  success: "text-emerald-500",
};

export function KpiCard({ title, value, hint, icon: Icon, tone = "default", href }: KpiCardProps) {
  const content = (
    <div className={cn(
      "relative overflow-hidden rounded-lg border border-border bg-card px-4 py-3 transition-colors",
      href && "cursor-pointer hover:border-primary/40 hover:bg-muted/20"
    )}>
      <div className="flex items-center justify-between gap-2">
        <p className="truncate text-xs font-medium text-muted-foreground">{title}</p>
        <Icon className={cn("size-4 shrink-0", toneClasses[tone])} aria-hidden="true" />
      </div>
      <p className="mt-1.5 text-2xl font-semibold tracking-tight tabular-nums text-foreground">{value}</p>
      {hint && <p className="mt-0.5 truncate text-[11px] text-muted-foreground">{hint}</p>}
    </div>
  );

  if (href) {
    return <Link href={href}>{content}</Link>;
  }
  return content;
}
