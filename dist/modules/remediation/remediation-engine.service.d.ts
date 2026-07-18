/**
 * RemediationEngineService — ADStrike
 *
 * Consumes Risk Engine output (AdStrikeDataService findings, attack paths,
 * chain, SimulatedImpact) and MITRE mapper output (MitreMapperService) to
 * produce prioritized, narrated remediation recommendations.
 *
 * What this service does that the existing remediation-plan tool does NOT:
 *   - Computes a numeric priority score (0–100) from CVSS, severity, chain
 *     position, exploit confidence, and asset criticality.
 *   - Assigns P0–P3 priority tiers with written rationale.
 *   - Generates business impact narratives (non-technical audience).
 *   - Generates security impact narratives (technical audience, MITRE-linked).
 *   - Enriches effort data: calendar estimate, rationale, primary owner.
 *   - Produces concrete, testable validation steps per finding.
 *   - Integrates MITRE detection/mitigation context inline.
 *   - Returns a sorted RemediationResult ready for direct tool/widget output.
 *
 * Design principles:
 *   - Stateless: no mutable instance state; every call is self-contained.
 *   - No PDF / rendering: returns plain serializable data only.
 *   - Reuses, never duplicates: data access via AdStrikeDataService;
 *     MITRE enrichment via MitreMapperService.
 *   - The existing remediation-plan MCP tool is untouched.
 */
import { AdStrikeDataService } from '../assess/adstrike-data.service.js';
import { MitreMapperService } from '../mitre/mitre-mapper.service.js';
import type { RemediationRequest, RemediationResult } from './remediation-engine.types.js';
export declare class RemediationEngineService {
    private readonly dataService;
    private readonly mitreMapper;
    constructor(dataService: AdStrikeDataService, mitreMapper: MitreMapperService);
    /**
     * Generate prioritized remediation recommendations for an assessment.
     *
     * Phase 1 — Collect: gather findings, remediations, chain, and asset data.
     * Phase 2 — Score: compute a 0–100 priority score per finding using CVSS,
     *             severity, chain position, exploit confidence, and asset risk.
     * Phase 3 — Enrich: generate business impact, security impact, effort, and
     *             validation steps for each recommendation.
     * Phase 4 — MITRE: attach enriched technique records for inline context.
     * Phase 5 — Sort and filter: apply priority tier filter; sort P0→P3,
     *             then by priorityScore descending within each tier.
     * Phase 6 — Summarize: compute executive summary narrative.
     *
     * @param request - Scoped remediation request.
     * @returns Sorted, narrated RemediationResult.
     */
    generateRecommendations(request: RemediationRequest): Promise<RemediationResult>;
    /**
     * Compute a 0–100 priority score by summing weighted signals.
     *
     * Components:
     *   CVSS (0–35) + Severity (0–25) + Asset risk (0–15) +
     *   Exploit confidence (0–15) + Chain bonus (0–10) = max 100.
     */
    private computePriorityScore;
    /**
     * Map a numeric priority score to a P-tier.
     * Override to P0 when the remediation is chain-breaking regardless of score,
     * to ensure chain-breaking fixes are never downgraded.
     */
    private scoreToPriority;
    private buildPriorityRationale;
    /**
     * Business impact — what happens to the organization if this finding is
     * NOT fixed. Non-technical language, operational consequences.
     */
    private buildBusinessImpact;
    /**
     * Security impact — what attack capabilities are unlocked by this finding.
     * Technical language, MITRE technique references.
     */
    private buildSecurityImpact;
    private buildEffort;
    private inferOwnerFromAsset;
    /**
     * Generate concrete, testable validation steps for a finding.
     *
     * Strategy:
     *   1. Emit one validation step derived from each fix action.
     *   2. Append one MITRE-driven detection validation step per linked
     *      technique (capped at 2 techniques to keep steps actionable).
     *   3. Always include a "re-run assessment" step as final confirmation.
     */
    private buildValidationSteps;
    /**
     * Derive a concrete validation step from a single fix action sentence.
     * Uses keyword heuristics to generate a testable PowerShell or tool command.
     */
    private validationStepFromFix;
    /**
     * Infer the best validation tool for a MITRE technique id.
     */
    private inferDetectionTool;
    private buildExecutiveSummary;
}
//# sourceMappingURL=remediation-engine.service.d.ts.map