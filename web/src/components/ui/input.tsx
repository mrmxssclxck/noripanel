import * as React from "react";

import { cn } from "@/lib/utils";

function Input({ className, type, ...props }: React.ComponentProps<"input">) {
  return (
    <input
      type={type}
      data-slot="input"
      className={cn(
        "flex h-11 w-full min-w-0 rounded-[18px] border border-white/[0.17] bg-white/[0.08] px-4 py-2 text-base text-foreground transition-all duration-200 outline-none selection:bg-primary selection:text-primary-foreground file:inline-flex file:h-7 file:border-0 file:bg-transparent file:text-sm file:font-medium placeholder:text-white/45 disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50 sm:h-11 md:text-sm",
        "hover:border-white/30 focus-visible:border-primary focus-visible:bg-white/[0.1] focus-visible:ring-[3px] focus-visible:ring-primary/20",
        "aria-invalid:border-destructive aria-invalid:ring-destructive/20",
        className,
      )}
      {...props}
    />
  );
}

export { Input };
