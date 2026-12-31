import * as React from "react";
import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";

import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex shrink-0 items-center justify-center gap-2 whitespace-nowrap rounded-full text-sm font-semibold transition-all duration-200 outline-none focus-visible:ring-4 focus-visible:ring-white/20 disabled:pointer-events-none disabled:opacity-50 active:scale-[0.98] [&_svg]:pointer-events-none [&_svg:not([class*='size-'])]:size-4 [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        default:
          "bg-primary text-primary-foreground shadow-[0_8px_16px_-12px_rgba(0,0,0,0.5),inset_0_1px_0_rgba(255,255,255,0.18)] hover:brightness-105",
        destructive:
          "border border-destructive/45 bg-destructive/15 text-destructive hover:bg-destructive/25",
        outline:
          "border border-white/[0.17] bg-white/[0.11] text-foreground hover:border-white/30 hover:bg-white/[0.16]",
        secondary: "bg-white/[0.11] text-foreground hover:bg-white/[0.16]",
        ghost: "text-muted-foreground hover:bg-white/[0.08] hover:text-foreground",
        link: "text-foreground underline-offset-4 hover:underline",
      },
      size: {
        default: "h-10 px-5 py-2 has-[>svg]:px-4",
        sm: "h-9 gap-1.5 rounded-full px-4 text-[13px] has-[>svg]:px-3",
        lg: "h-11 rounded-full px-6 has-[>svg]:px-5",
        icon: "size-10",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  },
);

function Button({
  className,
  variant,
  size,
  asChild = false,
  ...props
}: React.ComponentProps<"button"> &
  VariantProps<typeof buttonVariants> & {
    asChild?: boolean;
  }) {
  const Comp = asChild ? Slot : "button";
  return <Comp data-slot="button" className={cn(buttonVariants({ variant, size, className }))} {...props} />;
}

export { Button, buttonVariants };
