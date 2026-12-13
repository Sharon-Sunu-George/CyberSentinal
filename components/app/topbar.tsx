"use client"

import { useEffect, useState } from "react"
import { AlertCircle, ArrowLeft, Bell, CheckCircle2, FlaskConical, Loader2, Menu, RefreshCw, X } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { SidebarTrigger } from "@/components/ui/sidebar"
import { useAppState } from "./app-state"
import { NAV_ITEMS } from "./nav-config"
import { Logo, SidebarNav } from "./sidebar"
import { ActivityList } from "./activity-list"

export function Topbar() {
  const {
    view,
    isAssessing,
    assessmentError,
    clearAssessmentError,
    isStale,
    runAssessment,
    autoRefreshEnabled,
    toggleAutoRefresh,
    unread,
    markRead,
    activity,
    navigate,
    goBack,
    canGoBack,
    activeReport,
  } = useAppState()
  const [menuOpen, setMenuOpen] = useState(false)
  const [notifOpen, setNotifOpen] = useState(false)
  const [mounted, setMounted] = useState(false)

  useEffect(() => {
    setMounted(true)
  }, [])

  const item = NAV_ITEMS.find((n) => n.id === view) ?? NAV_ITEMS[0]

  return (
    <>
      <div className="sticky top-0 z-30 border-b border-border/70 bg-background/90 px-4 py-3 backdrop-blur supports-[backdrop-filter]:bg-background/75 lg:px-6">
        <div className="flex items-start gap-3">
          <SidebarTrigger className="mt-0.5 size-8 shrink-0 md:hidden [&_svg]:size-5!" />
          <Button
            variant="ghost"
            size="icon"
            className="hidden"
            onClick={() => setMenuOpen(true)}
            aria-label="Open navigation"
          >
            <Menu />
          </Button>
          <button
            type="button"
            onClick={() => navigate("landing")}
            className="lg:hidden cursor-pointer"
            title="CyberSentinel AI — Return to Home"
          >
            <Logo />
          </button>

          {canGoBack ? (
            <Button
              variant="ghost"
              size="icon"
              onClick={goBack}
              className="mt-0.5 size-8 shrink-0 text-muted-foreground hover:text-foreground"
              title="Navigate back"
              aria-label="Navigate back"
            >
              <ArrowLeft className="size-4" />
            </Button>
          ) : null}

          <div className="min-w-0 flex-1">
            <h1 className="truncate text-[15px] font-semibold tracking-tight text-foreground">
              {item.title}
            </h1>
            <p className="mt-0.5 hidden text-xs text-muted-foreground sm:block text-pretty">
              {item.description}
            </p>
          </div>

          <div className="flex shrink-0 items-center gap-1.5 sm:gap-2">
            <button
              type="button"
              onClick={toggleAutoRefresh}
              title={
                autoRefreshEnabled
                  ? "Simulated telemetry is active. Click to pause."
                  : "Simulated telemetry is paused. Click to resume."
              }
              className="hidden items-center gap-1.5 rounded-md px-2 py-1 text-[11px] text-muted-foreground transition hover:bg-muted/60 hover:text-foreground sm:inline-flex cursor-pointer"
            >
              <span className="relative flex size-1.5">
                {autoRefreshEnabled && (
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-success opacity-60" />
                )}
                <span
                  className={`relative inline-flex size-1.5 rounded-full ${
                    autoRefreshEnabled ? "bg-success" : "bg-muted-foreground"
                  }`}
                />
              </span>
              {autoRefreshEnabled ? "Live" : "Paused"}
            </button>

            {activeReport ? (
              <span
                className="hidden items-center gap-1 rounded-md bg-success/10 px-2 py-1 text-[11px] font-medium text-success lg:inline-flex"
                title="Findings extracted from an uploaded report."
              >
                <CheckCircle2 className="size-3 shrink-0" aria-hidden="true" />
                Report
              </span>
            ) : (
              <span
                className="hidden items-center gap-1 rounded-md bg-muted px-2 py-1 text-[11px] font-medium text-muted-foreground lg:inline-flex"
                title="Demonstration estate until a report or scan is loaded."
              >
                <FlaskConical className="size-3 shrink-0" aria-hidden="true" />
                Demo
              </span>
            )}

            <Button
              variant="ghost"
              size="icon"
              className="relative size-8"
              onClick={() => {
                setNotifOpen(true)
                markRead()
              }}
              aria-label={unread > 0 ? `Notifications, ${unread} unread` : "Notifications"}
            >
              <Bell className="size-4" />
              {unread > 0 ? (
                <span className="absolute -top-0.5 -right-0.5 flex size-4 items-center justify-center rounded-full bg-destructive font-mono text-[10px] font-semibold text-white">
                  {unread > 9 ? "9+" : unread}
                </span>
              ) : null}
            </Button>

            <Button onClick={runAssessment} disabled={isAssessing} size="sm" className="h-8">
              {isAssessing ? <Loader2 className="animate-spin" aria-hidden="true" /> : <RefreshCw aria-hidden="true" />}
              <span className="hidden sm:inline">{isAssessing ? "Assessing…" : "Run assessment"}</span>
            </Button>
          </div>
        </div>
      </div>

      {/* Assessment Error Banner */}
      {assessmentError && (
        <div className="flex items-center justify-between gap-3 border-b border-destructive/20 bg-destructive/10 px-4 py-2.5 text-xs text-destructive lg:px-6">
          <div className="flex items-center gap-2">
            <AlertCircle className="size-4 shrink-0" />
            <span>
              <strong>Assessment Error:</strong> {assessmentError}
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <Button
              size="sm"
              variant="outline"
              className="h-7 border-destructive/30 px-2.5 text-xs text-destructive hover:bg-destructive/10"
              onClick={runAssessment}
              disabled={isAssessing}
            >
              Retry
            </Button>
            <Button
              size="sm"
              variant="ghost"
              className="h-7 px-2 text-xs text-muted-foreground hover:text-foreground"
              onClick={clearAssessmentError}
            >
              <X className="size-3.5" />
            </Button>
          </div>
        </div>
      )}

      {mounted && isStale ? (
        <div className="border-b border-warning/20 bg-warning/10 px-4 py-2 text-xs text-warning lg:px-6">
          Telemetry changed — re-run the assessment to refresh scores.
        </div>
      ) : null}

      <Sheet open={menuOpen} onOpenChange={setMenuOpen}>
        <SheetContent side="left" className="w-72 bg-sidebar p-0">
          <SheetHeader className="border-b">
            <SheetTitle className="sr-only">Navigation</SheetTitle>
            <SheetDescription className="sr-only">Switch between application views</SheetDescription>
            <Logo />
          </SheetHeader>
          <div className="p-3">
            <SidebarNav onNavigate={() => setMenuOpen(false)} />
          </div>
        </SheetContent>
      </Sheet>

      <Sheet open={notifOpen} onOpenChange={setNotifOpen}>
        <SheetContent side="right" className="w-full sm:max-w-md">
          <SheetHeader className="border-b">
            <SheetTitle>Notifications</SheetTitle>
            <SheetDescription>Recent simulated events and assessments.</SheetDescription>
          </SheetHeader>
          <div className="flex-1 overflow-y-auto px-4">
            <ActivityList events={activity.slice(0, 8)} compact />
          </div>
          <div className="border-t p-4">
            <Button
              variant="outline"
              className="w-full"
              onClick={() => {
                setNotifOpen(false)
                navigate("activity")
              }}
            >
              View full activity log
            </Button>
          </div>
        </SheetContent>
      </Sheet>
    </>
  )
}
