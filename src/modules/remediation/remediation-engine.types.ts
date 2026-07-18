/**
 * Remediation Engine Types — ADStrike
 *
 * Request and result contracts for RemediationEngineService.
 *
 * These types are deliberately separate from the raw Remediation type in
 * assessment-provider.interface.ts. The fixture Remediation is a data record;
 * these types represent the engine's *computed* output: scored, narrated,
 * and ready for direct consumption by tools, widgets, and reports without
 * further transformation.
 *
 * No PDF or rendering logic. All output is plain, serializable data.
 */

import type { RiskLevel } from '../assess/assessment-engine.types.js';
import type { MitreMapResult } from '../mitre/mitre-mapper.types.js';

// =============================================================================
// Priority tier
// =============================================================================

/**
 * RemediationPriority
 *
 * Computed priority tier produced by the scoring engine.
 * Ordered from highest urgency to lowest: P0 > P1 > P2 > P3.
 *
 *  P0 — Break the chain: removes a step from the active escalation chain.
 *        Must be completed within 24–48 h.
 *  P1 — Critical exposure: does not break the chain but removes a critical
 *        vulnerability. Complete within 1 week.
 *  P2 — High exposure: high-severity finding with limited chaining risk.
 *        Complete within 30 days.
 *  P3 — Hygiene / informational: medium or low finding. Complete within
 *        90 days or next maintenance window.
 */
export type RemediationPriority = 'P0' | 'P1' | 'P2' | 'P3';

// =============================================================================
// Effort tier
// =============================================================================

/**
 * ImplementationEffort
 *
 * Enriched effort classification produced by the engine.
 * Each tier carries a canonical time estimate and complexity label.
 */
export interface ImplementationEffort {
  /**
   * Effort tier: low / medium / high / very-high.
   * Derived from the fixture effort string and chain-breaking status.
   */
  tier: 'low' | 'medium' | 'high' | 'very-high';
  /**
   * Estimated calendar time to complete all fixes (wall-clock, not FTE hours).
   * Example: "24 hours", "1–2 weeks".
   */
  estimate: string;
  /**
   * Human-readable complexity rationale explaining why this tier was assigned.
   */
  rationale: string;
  /**
   * Suggested owner team for the primary fix action.
   * Sourced from the fixture RemediationFix when available; otherwise derived
   * from the affected asset type.
   */
  primaryOwner: string;
}

// =============================================================================
// Validation step
// =============================================================================

/**
 * ValidationStep
 *
 * A single, concrete, testable action to confirm a remediation has succeeded.
 * Validation steps are tool-agnostic and can be executed by the blue team
 * without re-running the full assessment.
 */
export interface ValidationStep {
  /** Execution order (1-indexed). */
  order: number;
  /**
   * What to do and what to observe.
   * Written as an imperative instruction, e.g.:
   *   "Run: Get-ADComputer DC01 -Properties TrustedForDelegation | Select TrustedForDelegation
   *    Expected: TrustedForDelegation = False"
   */
  action: string;
  /**
   * Expected observable outcome that confirms success.
   * If this outcome is not met, the remediation is incomplete.
   */
  expectedOutcome: string;
  /**
   * Tool or platform used to perform validation.
   * Examples: "PowerShell", "Certipy", "BloodHound", "Nessus".
   */
  tool: string;
}

// =============================================================================
// Per-recommendation record
// =============================================================================

/**
 * RemediationRecommendation
 *
 * A fully scored, narrated remediation recommendation for one finding.
 * This is the canonical output unit of RemediationEngineService.
 *
 * Designed for direct consumption by:
 *   - MCP tool handlers (return as structured JSON)
 *   - Widget stat panels (priority + scores)
 *   - Future report generators (structured text sections)
 */
export interface RemediationRecommendation {
  /** Finding id this recommendation addresses, e.g. "FND-1042". */
  findingId: string;
  /** Finding title sourced from the data layer. */
  findingTitle: string;
  /** Asset id the finding is associated with, e.g. "DC01". */
  assetId: string;
  /** CVSS score of the underlying finding (0–10). */
  cvssScore: number;
  /** Severity of the underlying finding. */
  severity: string;

  // -----------------------------------------------------------------------
  // Engine-computed priority
  // -----------------------------------------------------------------------

  /**
   * Computed priority tier (P0–P3).
   * Factors: CVSS, severity, chain position, exploit confidence, asset risk.
   */
  priority: RemediationPriority;
  /**
   * Numeric priority score (0–100) used for sorting within the same priority
   * tier. Higher = more urgent.
   */
  priorityScore: number;
  /**
   * Human-readable explanation of why this priority was assigned.
   * Example: "P0: This finding is step 3 of the active escalation chain and
   * enables DCSync (CVSS 9.8). Fixing it breaks full domain compromise."
   */
  priorityRationale: string;

  // -----------------------------------------------------------------------
  // Impact narratives
  // -----------------------------------------------------------------------

  /**
   * Business impact — what operational consequences occur if this finding
   * remains unmitigated. Written for a non-technical executive audience.
   * Covers: service disruption, regulatory exposure, financial risk.
   */
  businessImpact: string;

  /**
   * Security impact — what attack capabilities are unlocked by this finding.
   * Written for a technical security audience.
   * References: MITRE technique names, attack paths, privilege levels gained.
   */
  securityImpact: string;

  // -----------------------------------------------------------------------
  // Remediation actions
  // -----------------------------------------------------------------------

  /**
   * Ordered list of concrete fix actions sourced from the data layer and
   * enriched with engine-computed context (e.g. dependencies between steps).
   */
  fixes: Array<{
    order: number;
    action: string;
    owner: string;
    eta: string;
    /** Whether this fix must be completed before subsequent fixes. */
    blocking: boolean;
  }>;

  /** Enriched implementation effort classification. */
  effort: ImplementationEffort;

  // -----------------------------------------------------------------------
  // Validation
  // -----------------------------------------------------------------------

  /**
   * Concrete, ordered validation steps to confirm the remediation is complete.
   * At least one validation step is always generated.
   */
  validationSteps: ValidationStep[];

  // -----------------------------------------------------------------------
  // MITRE context
  // -----------------------------------------------------------------------

  /**
   * Enriched MITRE ATT&CK technique records for the techniques linked to
   * this finding. Detections and mitigations from these records complement
   * the validation steps.
   */
  mitreTechniques: MitreMapResult['techniques'];

  // -----------------------------------------------------------------------
  // Simulated impact (from data layer)
  // -----------------------------------------------------------------------

  /**
   * Risk score delta if this finding is fully remediated.
   * Sourced from the fixture SimulatedImpact.
   */
  riskScoreDelta: number;
  /** Absolute risk score after remediation. */
  residualRiskScore: number;
  /** Whether applying this remediation breaks the escalation chain. */
  chainBreaking: boolean;
  /**
   * Which chain step this remediation breaks (1-indexed).
   * undefined when chainBreaking is false.
   */
  chainBreakStep?: number;
}

// =============================================================================
// Engine request and result
// =============================================================================

/**
 * RemediationRequest
 *
 * Input to RemediationEngineService.generateRecommendations().
 * Accepts Risk Engine output (AssessmentRunResult) and optionally an
 * already-computed MITRE map result.
 */
export interface RemediationRequest {
  /** The assessment id to generate recommendations for. */
  assessmentId: string;
  /**
   * Pre-computed MITRE map result from MitreMapperService.
   * When provided, avoids a redundant mapTechniques() call.
   * When omitted, the engine calls MitreMapperService internally.
   */
  mitreMapResult?: MitreMapResult;
  /**
   * Limit the number of recommendations returned.
   * Defaults to all findings with remediation data.
   */
  limit?: number;
  /**
   * Only return recommendations at or above this priority tier.
   * Example: 'P1' returns P0 and P1 recommendations only.
   */
  minimumPriority?: RemediationPriority;
}

/**
 * RemediationResult
 *
 * Complete output of RemediationEngineService.generateRecommendations().
 */
export interface RemediationResult {
  /** Assessment id these recommendations belong to. */
  assessmentId: string;
  /** ISO 8601 timestamp when generateRecommendations() was called. */
  generatedAt: string;
  /** Total number of findings with remediation data in this assessment. */
  totalFindingsWithRemediation: number;
  /** Number of P0 (chain-breaking) recommendations in this result. */
  p0Count: number;
  /** Number of P1 recommendations. */
  p1Count: number;
  /** Number of P2 recommendations. */
  p2Count: number;
  /** Number of P3 recommendations. */
  p3Count: number;
  /**
   * Fully scored, narrated recommendations.
   * Sorted: P0 first, then by priorityScore descending within tier.
   */
  recommendations: RemediationRecommendation[];
  /**
   * Combined narrative summarising the remediation priority order and
   * expected risk reduction if all P0 items are completed.
   */
  executiveSummary: string;
}
