"use client";

import { useSyncExternalStore } from "react";

export type ToastKind = "success" | "error" | "info" | "warning";

export type ToastItem = {
  id: number;
  kind: ToastKind;
  title: string;
  message?: string;
};

let seq = 0;
let items: ToastItem[] = [];
const listeners = new Set<() => void>();

function emit() {
  listeners.forEach((l) => l());
}

export function toast(kind: ToastKind, title: string, message?: string) {
  const id = ++seq;
  items = [...items, { id, kind, title, message }].slice(-5);
  emit();
  window.setTimeout(() => {
    items = items.filter((t) => t.id !== id);
    emit();
  }, 5000);
}

toast.success = (title: string, message?: string) => toast("success", title, message);
toast.error = (title: string, message?: string) => toast("error", title, message);
toast.info = (title: string, message?: string) => toast("info", title, message);
toast.warning = (title: string, message?: string) => toast("warning", title, message);

export function dismissToast(id: number) {
  items = items.filter((t) => t.id !== id);
  emit();
}

export function useToasts() {
  return useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
    () => items,
    () => items
  );
}