import * as React from "react";
import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

import { cn } from "@/lib/utils";

type InfoHintProps = {
  children: React.ReactNode;
  title?: string;
  className?: string;
};

type PopoverPos = {
  left: number;
  top: number;
  above: boolean;
};

const POPOVER_WIDTH = 350;
const EDGE_GAP = 12;

// Small "i" button that opens a glass popover with an explanation.
export function InfoHint({ children, title, className }: InfoHintProps) {
  const [pos, setPos] = useState<PopoverPos | null>(null);
  const rootRef = useRef<HTMLSpanElement>(null);
  const popRef = useRef<HTMLSpanElement>(null);
  const id = React.useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const open = pos !== null;

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setPos(null);
    };
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node;
      if (rootRef.current?.contains(target) || popRef.current?.contains(target)) return;
      setPos(null);
    };
    const onViewportChange = () => setPos(null);
    document.addEventListener("keydown", onKey);
    document.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("resize", onViewportChange);
    window.addEventListener("scroll", onViewportChange, true);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("resize", onViewportChange);
      window.removeEventListener("scroll", onViewportChange, true);
    };
  }, [open]);

  const toggle = (e: React.MouseEvent<HTMLButtonElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (open) {
      setPos(null);
      return;
    }
    const rect = e.currentTarget.getBoundingClientRect();
    const width = Math.min(window.innerWidth * 0.8, POPOVER_WIDTH);
    const maxLeft = Math.max(EDGE_GAP, window.innerWidth - width - EDGE_GAP);
    const left = Math.min(Math.max(rect.left, EDGE_GAP), maxLeft);
    const above = rect.bottom > window.innerHeight - 230;
    setPos({ left, top: above ? rect.top - 8 : rect.bottom + 8, above });
  };

  return (
    <span ref={rootRef} className={cn("relative inline-flex shrink-0 align-middle", className)}>
      <button
        type="button"
        aria-label={title ? `Пояснение: ${title}` : "Пояснение"}
        aria-expanded={open}
        aria-controls={id}
        onClick={toggle}
        className={cn(
          "flex size-6 items-center justify-center rounded-full border font-sans text-[11px] leading-none font-bold transition-all duration-200 outline-none focus-visible:ring-4 focus-visible:ring-primary/25",
          open
            ? "border-primary bg-primary text-primary-foreground"
            : "border-edge bg-glass-2 text-muted-foreground hover:border-edge-strong hover:bg-glass-3 hover:text-foreground",
        )}
      >
        i
      </button>
      {pos &&
        createPortal(
          <span
            ref={popRef}
            id={id}
            role="dialog"
            aria-label={title ?? "Пояснение"}
            style={{
              position: "fixed",
              left: pos.left,
              top: pos.top,
              width: `min(80vw, ${POPOVER_WIDTH}px)`,
              transform: pos.above ? "translateY(-100%)" : undefined,
            }}
            className="z-[60] block rounded-[18px] border border-edge bg-popover/95 p-3.5 text-left font-sans text-xs leading-relaxed font-medium text-foreground shadow-[inset_0_1px_0_var(--hi),0_24px_50px_-16px_rgba(0,0,0,0.6)] backdrop-blur-xl"
          >
            {title && (
              <span className="mb-1.5 block text-[10px] font-bold tracking-[0.1em] text-primary uppercase">{title}</span>
            )}
            <span className="block text-white/85 [&_code]:rounded [&_code]:bg-glass-2 [&_code]:px-1 [&_code]:py-0.5 [&_code]:text-[11px] [&_code]:text-foreground">
              {children}
            </span>
          </span>,
          document.body,
        )}
    </span>
  );
}
