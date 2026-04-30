import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider",
  {
    variants: {
      variant: {
        default: "border-cyan-400/40 bg-cyan-400/10 text-cyan-200",
        outline: "border-slate-700 bg-slate-900 text-slate-300",
        success: "border-emerald-400/40 bg-emerald-400/10 text-emerald-200",
        warning: "border-amber-400/40 bg-amber-400/10 text-amber-200",
        danger: "border-rose-400/40 bg-rose-400/10 text-rose-200",
        info: "border-sky-400/40 bg-sky-400/10 text-sky-200",
        muted: "border-slate-700 bg-slate-800 text-slate-300",
      },
    },
    defaultVariants: { variant: "default" },
  }
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <div className={cn(badgeVariants({ variant }), className)} {...props} />;
}
