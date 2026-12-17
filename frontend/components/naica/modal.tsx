"use client";

import { useEffect, useRef } from "react";
import { cn } from "@/lib/utils";
import { FOCUSABLE_SELECTOR, nextFocusIndex } from "@/lib/focus";

interface ModalProps {
  onClose: () => void;
  /** id du titre (obligatoire : nom accessible de la boîte de dialogue). */
  labelledBy: string;
  describedBy?: string;
  /** center = fenêtre centrée ; drawer = panneau latéral droit ; top = palette (haut de l'écran). */
  variant?: "center" | "drawer" | "top";
  /** Clic sur le fond ferme la fenêtre (défaut : oui). */
  dismissible?: boolean;
  className?: string;
  children: React.ReactNode;
}

const PANEL: Record<NonNullable<ModalProps["variant"]>, string> = {
  center: "flex w-full justify-center",
  drawer: "flex h-full w-full justify-end",
  top: "flex w-full justify-center",
};

// Pile des boîtes ouvertes : seule la plus récente réagit au clavier (fenêtre de résolution ouverte depuis un tiroir).
const openStack: symbol[] = [];

const OVERLAY: Record<NonNullable<ModalProps["variant"]>, string> = {
  center: "items-center justify-center p-4",
  drawer: "justify-end",
  top: "items-start justify-center p-4 pt-[15vh]",
};

/**
 * Boîte de dialogue accessible : role="dialog" + aria-modal, nom accessible, Échap pour fermer,
 * piège à focus (Tab / Maj+Tab), focus initial dans la fenêtre et restitution du focus à l'élément d'origine.
 */
export function Modal({ onClose, labelledBy, describedBy, variant = "center", dismissible = true, className, children }: ModalProps) {
  const panelRef = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  useEffect(() => {
    onCloseRef.current = onClose;
  });

  useEffect(() => {
    const me = Symbol("modal");
    openStack.push(me);
    const opener = document.activeElement as HTMLElement | null;
    const panel = panelRef.current;
    const focusables = () => (panel ? Array.from(panel.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)) : []);
    // Focus initial : premier champ de saisie, sinon premier élément focalisable, sinon le panneau lui-même.
    const first = panel?.querySelector<HTMLElement>("[data-autofocus], input, textarea, select") ?? focusables()[0] ?? panel;
    first?.focus();
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";

    function onKey(e: KeyboardEvent) {
      if (openStack[openStack.length - 1] !== me) return;
      if (e.key === "Escape") {
        e.stopPropagation();
        onCloseRef.current();
        return;
      }
      if (e.key !== "Tab") return;
      const list = focusables();
      if (list.length === 0) {
        e.preventDefault();
        panel?.focus();
        return;
      }
      const idx = list.indexOf(document.activeElement as HTMLElement);
      const target = nextFocusIndex(list.length, idx, e.shiftKey);
      // On ne détourne Tab qu'aux extrémités (ou hors de la liste) ; ailleurs le navigateur suit l'ordre naturel.
      if (idx < 0 || (e.shiftKey && idx === 0) || (!e.shiftKey && idx === list.length - 1)) {
        e.preventDefault();
        list[target]?.focus();
      }
    }
    document.addEventListener("keydown", onKey, true);
    return () => {
      document.removeEventListener("keydown", onKey, true);
      openStack.splice(openStack.indexOf(me), 1);
      document.body.style.overflow = prevOverflow;
      if (opener && document.contains(opener)) opener.focus(); // restitution du focus
    };
  }, []);

  return (
    <div
      className={cn("fixed inset-0 z-60 flex bg-black/50", OVERLAY[variant])}
      onMouseDown={(e) => {
        if (dismissible && e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={labelledBy}
        aria-describedby={describedBy}
        tabIndex={-1}
        className={cn("outline-none", PANEL[variant], className)}
      >
        {children}
      </div>
    </div>
  );
}
