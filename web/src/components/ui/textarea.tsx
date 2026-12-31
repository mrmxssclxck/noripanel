import * as React from "react";

import { cn } from "@/lib/utils";

function Textarea({ className, ...props }: React.ComponentProps<"textarea">) {
  return (
    <textarea
      data-slot="textarea"
      className={cn(
        "flex min-h-28 w-full rounded-xl border border-white/10 bg-white/[0.03] px-3.5 py-2.5 text-base shadow-[0_1px_0_0_rgba(255,255,255,0.03)_inset] transition-all duration-200 outline-none selection:bg-primary selection:text-primary-foreground placeholder:text-muted-foreground/60 disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50 md:text-sm",
        "hover:border-white/15 focus-visible:border-primary/60 focus-visible:bg-white/[0.05] focus-visible:ring-4 focus-visible:ring-primary/10",
        "aria-invalid:border-destructive aria-invalid:ring-destructive/20",
        className,
      )}
      {...props}
    />
  );
}

export { Textarea };
