"use client"

import { ShieldCheck } from "lucide-react"
import {
  Sidebar as ShadcnSidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar"
import { cn } from "@/lib/utils"
import { useAppState } from "./app-state"
import { NAV_ITEMS } from "./nav-config"

export function Logo({ onClick }: { onClick?: () => void }) {
  const { navigate } = useAppState()
  return (
    <div
      onClick={() => {
        if (onClick) onClick()
        else navigate("landing")
      }}
      className="flex items-center gap-2.5 cursor-pointer select-none transition-opacity hover:opacity-85"
      role="button"
      tabIndex={0}
      title="CyberSentinel AI — Return to Home / Welcome Screen"
    >
      <span className="flex size-8 items-center justify-center rounded-lg border border-primary/40 bg-primary/15 text-primary shadow-xs">
        <ShieldCheck className="size-4.5" aria-hidden="true" />
      </span>
      <span className="flex flex-col leading-tight">
        <span className="text-sm font-semibold tracking-tight text-foreground">CyberSentinel AI</span>
        <span className="text-[11px] text-muted-foreground">Risk &amp; Investment Intelligence</span>
      </span>
    </div>
  )
}

export function SidebarNav({ onNavigate }: { onNavigate?: () => void }) {
  const { view, navigate, gaps, unread } = useAppState()
  return (
    <SidebarGroup className="p-0">
      <SidebarGroupLabel className="px-2 pb-1.5 text-[11px] font-medium uppercase tracking-wider text-muted-foreground/70">
        Intelligence Workspace
      </SidebarGroupLabel>
      <SidebarGroupContent>
        <SidebarMenu className="gap-1">
          {NAV_ITEMS.map((item) => {
            const active = item.id === view
            const Icon = item.icon
            const count = item.id === "gaps" ? gaps.length : item.id === "activity" && unread > 0 ? unread : null
            return (
              <SidebarMenuItem key={item.id}>
                <SidebarMenuButton
                  tooltip={item.label}
                  isActive={active}
                  onClick={() => {
                    navigate(item.id)
                    onNavigate?.()
                  }}
                  aria-current={active ? "page" : undefined}
                  className={cn(
                    "h-9 gap-2.5 rounded-lg px-2.5 text-sm transition-colors cursor-pointer",
                    active
                      ? "active-sidebar-item bg-sidebar-accent text-foreground font-medium"
                      : "text-muted-foreground hover:bg-sidebar-accent/50 hover:text-foreground",
                  )}
                >
                  <Icon className={cn("size-4 shrink-0", active ? "text-primary" : "")} aria-hidden="true" />
                  <span className="flex-1 truncate">{item.label}</span>
                  {count !== null ? (
                    <span className="rounded-md bg-muted px-1.5 py-px font-mono text-[10px] tabular-nums text-muted-foreground">
                      {count}
                    </span>
                  ) : null}
                </SidebarMenuButton>
              </SidebarMenuItem>
            )
          })}
        </SidebarMenu>
      </SidebarGroupContent>
    </SidebarGroup>
  )
}

export function Sidebar() {
  return (
    <ShadcnSidebar className="border-r border-sidebar-border bg-sidebar">
      <SidebarHeader className="flex h-14 justify-center border-b border-sidebar-border px-4">
        <Logo />
      </SidebarHeader>
      <SidebarContent className="p-3">
        <SidebarNav />
      </SidebarContent>
      <SidebarFooter className="border-t border-sidebar-border p-3">
        <div className="rounded-lg border border-border/60 bg-muted/20 px-3 py-2.5">
          <p className="text-xs font-medium text-foreground">Demonstration data</p>
          <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">
            Replace with a report or live scan.
          </p>
        </div>
      </SidebarFooter>
    </ShadcnSidebar>
  )
}
