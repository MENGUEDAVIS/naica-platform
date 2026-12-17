"use client";

import { useMemo, useState, type ReactNode } from "react";
import { ArrowUpDown, ArrowUp, ArrowDown, Download, ChevronLeft, ChevronRight } from "lucide-react";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { cn } from "@/lib/utils";

export interface Column<T> {
  key: string;
  header: string;
  render?: (row: T) => ReactNode;
  sortValue?: (row: T) => string | number;
  csv?: (row: T) => string | number;
  align?: "right";
  className?: string;
}

function csvCell(raw: string | number | null | undefined): string {
  let s = String(raw ?? "");
  // Neutralise l'injection de formules CSV (CWE-1236) pour Excel / LibreOffice
  if (/^[=+\-@\t\r]/.test(s)) {
    s = "'" + s;
  }
  return `"${s.replace(/"/g, '""')}"`;
}

function exportCsv<T>(name: string, columns: Column<T>[], rows: T[]) {
  const cols = columns.filter((c) => c.csv || c.sortValue);
  const head = cols.map((c) => csvCell(c.header)).join(",");
  const lines = rows.map((r) =>
    cols
      .map((c) => {
        const v = c.csv ? c.csv(r) : c.sortValue ? c.sortValue(r) : "";
        return csvCell(v);
      })
      .join(",")
  );
  const blob = new Blob(["﻿" + [head, ...lines].join("\n")], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${name}.csv`;
  a.click();
  URL.revokeObjectURL(url);
}

export function DataTable<T>({
  columns,
  rows,
  pageSize = 25,
  csvName,
  rowKey,
}: {
  columns: Column<T>[];
  rows: T[];
  pageSize?: number;
  csvName?: string;
  rowKey: (row: T, i: number) => string | number;
}) {
  const [sortKey, setSortKey] = useState<string | null>(null);
  const [dir, setDir] = useState<"asc" | "desc">("asc");
  const [page, setPage] = useState(0);

  const sorted = useMemo(() => {
    if (!sortKey) return rows;
    const col = columns.find((c) => c.key === sortKey);
    if (!col?.sortValue) return rows;
    const s = [...rows].sort((a, b) => {
      const va = col.sortValue!(a);
      const vb = col.sortValue!(b);
      if (va < vb) return dir === "asc" ? -1 : 1;
      if (va > vb) return dir === "asc" ? 1 : -1;
      return 0;
    });
    return s;
  }, [rows, sortKey, dir, columns]);

  const pages = Math.ceil(sorted.length / pageSize);
  const p = Math.min(page, Math.max(0, pages - 1));
  const view = sorted.slice(p * pageSize, p * pageSize + pageSize);

  function toggleSort(key: string) {
    if (sortKey === key) setDir((d) => (d === "asc" ? "desc" : "asc"));
    else {
      setSortKey(key);
      setDir("asc");
    }
  }

  return (
    <div>
      <div className="flex items-center justify-between px-4 py-2">
        <span className="text-xs text-muted-foreground">{sorted.length} lignes</span>
        {csvName && (
          <button
            onClick={() => exportCsv(csvName, columns, sorted)}
            className="flex items-center gap-1.5 rounded-md border border-border bg-card px-2 py-1 text-xs text-muted-foreground hover:bg-muted"
          >
            <Download className="size-3.5" /> Export CSV
          </button>
        )}
      </div>
      <div className="overflow-x-auto">
        <Table>
          <TableHeader>
            <TableRow>
              {columns.map((c) => (
                <TableHead key={c.key} className={cn(c.align === "right" && "text-right", c.className)}>
                  {c.sortValue ? (
                    <button
                      onClick={() => toggleSort(c.key)}
                      className={cn(
                        "inline-flex items-center gap-1 hover:text-foreground",
                        c.align === "right" && "flex-row-reverse"
                      )}
                    >
                      {c.header}
                      {sortKey === c.key ? (
                        dir === "asc" ? (
                          <ArrowUp className="size-3" />
                        ) : (
                          <ArrowDown className="size-3" />
                        )
                      ) : (
                        <ArrowUpDown className="size-3 opacity-40" />
                      )}
                    </button>
                  ) : (
                    c.header
                  )}
                </TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {view.map((r, i) => (
              <TableRow key={rowKey(r, i)}>
                {columns.map((c) => (
                  <TableCell key={c.key} className={cn(c.align === "right" && "text-right", c.className)}>
                    {c.render ? c.render(r) : c.sortValue ? String(c.sortValue(r)) : null}
                  </TableCell>
                ))}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      {pages > 1 && (
        <div className="flex items-center justify-end gap-2 px-4 py-2 text-xs text-muted-foreground">
          <span>
            Page {p + 1} / {pages}
          </span>
          <button
            disabled={p === 0}
            onClick={() => setPage(p - 1)}
            className="rounded border border-border p-1 disabled:opacity-40"
          >
            <ChevronLeft className="size-3.5" />
          </button>
          <button
            disabled={p >= pages - 1}
            onClick={() => setPage(p + 1)}
            className="rounded border border-border p-1 disabled:opacity-40"
          >
            <ChevronRight className="size-3.5" />
          </button>
        </div>
      )}
    </div>
  );
}
