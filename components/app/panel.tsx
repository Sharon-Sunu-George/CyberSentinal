import type { ReactNode } from "react"
import { DashboardCard, DetailHeader } from "@/components/watermelon/capitalio-dashboard/components/capitalio/shared"
import { cn } from "@/lib/utils"

export function Panel({
  title,
  description,
  action,
  children,
  className,
  bodyClassName,
}: {
  title: string
  description?: string
  action?: ReactNode
  children: ReactNode
  className?: string
  bodyClassName?: string
}) {
  return (
    <DashboardCard className={cn("flex flex-col p-0 overflow-hidden", className)}>
      <div className="border-b border-border/80 px-4 py-3.5">
        <DetailHeader title={title} subtitle={description}>
          {action}
        </DetailHeader>
      </div>
      <div className={cn("flex-1 p-4", bodyClassName)}>{children}</div>
    </DashboardCard>
  )
}

export function EmptyState({ title, description, icon }: { title: string; description?: string; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-4 py-10 text-center">
      {icon ? <div className="text-muted-foreground">{icon}</div> : null}
      <p className="text-sm font-medium text-foreground">{title}</p>
      {description ? <p className="max-w-sm text-xs text-muted-foreground text-pretty">{description}</p> : null}
    </div>
  )
}
