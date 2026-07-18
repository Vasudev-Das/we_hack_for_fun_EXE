/**
 * Assessment Engine Types — ADStrike
 *
 * Request and result shapes for AssessmentEngineService.runAssessment().
 *
 * These types are distinct from the provider-level domain types defined in
 * assessment-provider.interface.ts. They represent the orchestrated,
 * summarized output of a full assessment run: discovered assets, validated
 * attack paths, and aggregated risk metrics.
 *
 * Tools (e.g. run-red-team-assessment) and widgets should format their
 * output from AssessmentRunResult rather than calling data-service methods
 * directly, so the summarization logic stays in one place.
 */

import type { AdAsset, AttackPathStep } from './providers/assessment-provider.interface.js';

// =============================================================================
// Shared enums / literals
// =============================================================================

/**
 * Asset type values matching the existing tool inputSchema and fixture data.
 * Kept in sync with the Zod enum in assess.tools.ts.
 */
export type AssetType =
  | 'domain-controller'
  | 'certificate-authority'
  | 'member-server'
  | 'workstation';

/**
 * Overall risk tier for an assessment or asset.
 * Ordered from highest to lowest: critical > high > medium > low > info.
 */
export type RiskLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

// =============================================================================
// Request
// =============================================================================

/**
 * AssessmentRequest
 *
 * Input to AssessmentEngineService.runAssessment(). Mirrors the subset of
 * run-red-team-assessment parameters that drive discovery and path validation.
 */
export interface AssessmentRequest {
  /**
   * Authorized assessment id as registered in the data source.
   * Example: "ASMT-2026-0714"
   */
  assessmentId: string;

  /**
   * AD domain scope to filter discovered assets.
   * Example: "CORP.LOCAL"
   * Falls back to the assessment's own scope field when omitted.
   */
  scope?: string;

  /**
   * Optional asset-type filter applied during discovery.
   * When omitted, all asset types in scope are returned.
   */
  type?: AssetType;
}

// =============================================================================
// Result sub-types
// =============================================================================

/**
 * ValidatedPathResult
 *
 * The engine's normalized view of one asset's attack-path validation.
 *
 * When exploitable is false, assetId, hostname, exploitable, and message are
 * always present. All other fields are present only when a path was found.
 */
export interface ValidatedPathResult {
  assetId: string;
  hostname: string;
  exploitable: boolean;
  confidence?: string;
  title?: string;
  summary?: string;
  steps?: AttackPathStep[];
  mitreTags?: string[];
  findingIds?: string[];
  impact?: string;
  /** Human-readable explanation when no path was found. */
  message?: string;
}

/**
 * AssessmentSummary
 *
 * Aggregated metrics produced by AssessmentEngineService after running
 * discovery and path validation. Suitable for executive dashboards, health
 * checks, and cross-assessment comparisons (roadmap M-08).
 */
export interface AssessmentSummary {
  /** Total count of assets discovered within the request scope. */
  totalAssets: number;
  /** Count of validated paths where exploitable === true. */
  exploitablePaths: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  /**
   * Derived overall risk tier for this assessment run.
   * Rule: any critical finding + any exploitable path = critical.
   */
  overallRisk: RiskLevel;
  /**
   * De-duplicated, sorted MITRE ATT&CK technique ids observed across all
   * findings and validated path steps in this run.
   */
  mitreTechniques: string[];
}

// =============================================================================
// Top-level result
// =============================================================================

/**
 * AssessmentRunResult
 *
 * Complete output of one AssessmentEngineService.runAssessment() call.
 *
 * Validated paths are sorted: exploitable entries first, then alphabetically
 * by assetId for deterministic output regardless of data-source order.
 */
export interface AssessmentRunResult {
  assessmentId: string;
  /** Effective scope used for discovery (from request or assessment metadata). */
  scope: string;
  type?: AssetType;
  /** ISO 8601 timestamp when runAssessment() was called. */
  startedAt: string;
  /** ISO 8601 timestamp when runAssessment() returned. */
  completedAt: string;
  /** All assets discovered within the resolved scope. */
  assets: AdAsset[];
  /**
   * One ValidatedPathResult per asset that has a registered attack path.
   * Sorted: exploitable first, then by assetId.
   */
  validatedPaths: ValidatedPathResult[];
  summary: AssessmentSummary;
}
