"use client"

import { useMemo } from "react"
import { ArrowUpRight, Check, Play, ShieldCheck } from "lucide-react"
import { useAppState } from "@/components/app/app-state"
import { formatCurrency } from "@/lib/format"
import { DEFAULT_BUDGET, investmentOptions } from "@/lib/investments"
import { optimizeBudget } from "@/lib/optimizer"

export function LandingView() {
  const { navigate, assessment, dataset, currency } = useAppState()

  const optResult = useMemo(
    () => optimizeBudget(dataset, investmentOptions, DEFAULT_BUDGET),
    [dataset],
  )

  const quantifiedAle =
    assessment.backendResult?.metrics?.annual_loss_expectancy ??
    optResult.proposed.baselineExposure

  const cards = [
    {
      title: "FAIR Risk Quantification",
      description:
        "Model Single & Annualized Loss Expectancy across critical assets and security controls.",
      meta: "SLE · LEF · ALE MODELING",
      primaryLabel: "Start Risk Analysis",
      primaryTarget: "risk-assessment" as const,
      secondaryLabel: "Baseline Overview",
      secondaryTarget: "overview" as const,
    },
    {
      title: "Security Report AI",
      description:
        "Ingest vulnerability scans, PDFs, or CSVs to extract CVEs and recalculate financial risk.",
      meta: "PDF · DOCX · CSV · OCR",
      primaryLabel: "Upload & Analyze",
      primaryTarget: "report-upload" as const,
      secondaryLabel: "Sample Report Demo",
      secondaryTarget: "overview" as const,
    },
    {
      title: "Perimeter & Budget Agent",
      description:
        "Run passive TLS and exposure checks on live URLs and optimize remediation spend.",
      meta: "TLS · HEADERS · ROSI PLAN",
      primaryLabel: "Launch Scanner",
      primaryTarget: "agent-simulation" as const,
      secondaryLabel: "Self-Guided Sandbox",
      secondaryTarget: "agent-simulation" as const,
    },
  ]

  return (
    <div className="relative flex min-h-screen w-full flex-col justify-between overflow-hidden bg-[#04050A] text-white">
      {/* Ambient Light Washes */}
      <div
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            "radial-gradient(ellipse 70% 45% at 50% -5%, rgba(79, 70, 229, 0.22), transparent 70%)",
        }}
        aria-hidden="true"
      />
      <div
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            "radial-gradient(ellipse 65% 40% at 50% 72%, rgba(67, 56, 202, 0.14), transparent 75%)",
        }}
        aria-hidden="true"
      />

      {/* Top Bar */}
      <header className="relative z-10 w-full">
        <div className="mx-auto flex h-16 w-full max-w-6xl items-center justify-between px-6">
          <div className="flex items-center gap-2.5 min-w-0">
            <ShieldCheck className="size-5 shrink-0 text-indigo-400" aria-hidden="true" />
            <span className="text-sm font-semibold tracking-tight text-white whitespace-nowrap">
              CyberSentinel AI
            </span>
            <span className="hidden text-sm text-zinc-500 sm:inline truncate">
              Risk &amp; Investment Intelligence
            </span>
          </div>

          <div className="flex items-center gap-4 shrink-0">
            <span className="hidden items-center gap-1.5 font-mono text-xs text-zinc-400 sm:inline-flex">
              <span className="size-1.5 rounded-full bg-indigo-400" aria-hidden="true" />
              FAIR Engine v3
            </span>
            <button
              type="button"
              onClick={() => navigate("overview")}
              className="inline-flex items-center gap-1.5 rounded-full border border-white/10 bg-white/[0.06] px-4 py-1.5 text-xs font-medium text-zinc-100 transition hover:bg-white/[0.12] cursor-pointer"
            >
              <span>Executive Overview</span>
              <ArrowUpRight className="size-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      </header>

      {/* Main Hero + Three Luminous Glass Cards */}
      <main className="relative z-10 mx-auto flex w-full max-w-6xl flex-col items-center px-6 py-6">
        <div className="text-center">
          <span className="inline-flex items-center rounded-full border border-indigo-400/20 bg-indigo-500/10 px-3 py-1 text-xs font-medium tracking-wide text-indigo-300">
            CYBER RISK &amp; INVESTMENT INTELLIGENCE
          </span>

          <h1 className="mx-auto mt-4 max-w-2xl text-4xl font-semibold leading-[1.12] tracking-tight text-white md:text-[46px]">
            Quantify Cyber Risk.
            <br />
            Prioritize Every Decision.
          </h1>

          <p className="mx-auto mt-3.5 max-w-lg text-[15px] leading-relaxed text-zinc-400">
            Translate technical vulnerabilities into financial exposure, ingest security reports, and optimize defense budgets.
          </p>
        </div>

        <div className="mx-auto mt-10 grid w-full grid-cols-1 gap-6 md:grid-cols-3">
          {cards.map((card) => (
            <div
              key={card.title}
              className="relative flex min-h-[340px] flex-col justify-between overflow-hidden rounded-2xl border border-indigo-400/25 p-7 text-center transition-all duration-300 hover:-translate-y-1 hover:border-indigo-300/50"
              style={{
                background:
                  "radial-gradient(125% 85% at 50% 100%, rgba(99, 102, 241, 0.34) 0%, rgba(23, 25, 48, 0.82) 52%, rgba(9, 11, 20, 0.96) 100%)",
                boxShadow:
                  "inset 0 1px 0 0 rgba(255, 255, 255, 0.16), 0 20px 50px -20px rgba(79, 70, 229, 0.25)",
              }}
            >
              {/* Diagonal Glass Sheen Overlay */}
              <div
                className="pointer-events-none absolute inset-0 bg-gradient-to-br from-white/[0.05] via-transparent to-transparent"
                aria-hidden="true"
              />

              {/* Top Block */}
              <div className="relative z-10">
                <h2 className="text-lg font-semibold tracking-tight text-white">
                  {card.title}
                </h2>
                <p className="mx-auto mt-2.5 max-w-[260px] text-sm leading-relaxed text-zinc-300/80">
                  {card.description}
                </p>
              </div>

              {/* Middle Subtle Metadata Divider */}
              <div className="relative z-10 my-4 border-y border-white/[0.06] py-2 font-mono text-[11px] uppercase tracking-widest text-indigo-300/75">
                {card.meta}
              </div>

              {/* Bottom Action Stack */}
              <div className="relative z-10 mx-auto flex w-full max-w-[220px] flex-col">
                <button
                  type="button"
                  onClick={() => navigate(card.primaryTarget)}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-full bg-white py-2.5 text-sm font-medium text-zinc-950 shadow-sm transition hover:bg-zinc-100 cursor-pointer"
                >
                  <Play className="size-3.5 fill-current" aria-hidden="true" />
                  <span>{card.primaryLabel}</span>
                </button>
                <button
                  type="button"
                  onClick={() => navigate(card.secondaryTarget)}
                  className="mt-2 inline-flex w-full items-center justify-center gap-1.5 rounded-full border border-white/15 bg-white/[0.07] py-2 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.13] cursor-pointer"
                >
                  <Check className="size-3.5 text-indigo-300" aria-hidden="true" />
                  <span>{card.secondaryLabel}</span>
                </button>
              </div>
            </div>
          ))}
        </div>
      </main>

      {/* Subtle Bottom Baseline Strip */}
      <footer className="relative z-10 mx-auto w-full max-w-6xl px-6 pb-6 pt-2">
        <div className="flex flex-wrap items-center justify-center gap-x-6 gap-y-2 font-mono text-xs text-zinc-500">
          <span>Portfolio Posture: {assessment.overallScore}/100</span>
          <span aria-hidden="true">·</span>
          <span>Annualized Loss: {formatCurrency(quantifiedAle, currency)}/yr</span>
          <span aria-hidden="true">·</span>
          <span>
            {assessment.assetRisks.length} Monitored Asset
            {assessment.assetRisks.length === 1 ? "" : "s"}
          </span>
        </div>
      </footer>
    </div>
  )
}
