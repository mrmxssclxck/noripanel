import * as React from "react";

import { cn } from "@/lib/utils";

function Textarea({ className, ...props }: React.ComponentProps<"textarea">) {
  return (
    <textarea
      data-slot="textarea"
      className={cn(
        "flex min-h-28 w-full rounded-[18px] border border-white/[0.17] bg-white/[0.08] px-4 py-3 text-base text-foreground transition-all duration-200 outline-none selection:bg-primary selection:text-primary-foreground placeholder:text-white/45 disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50 md:text-sm",
        "hover:border-white/30 focus-visible:border-primary focus-visible:bg-white/[0.1] focus-visible:ring-[3px] focus-visible:ring-primary/20",
        "aria-invalid:border-destructive aria-invalid:ring-destructive/20",
        className,
      )}
      {...props}
    />
  );
}

export { Textarea };
