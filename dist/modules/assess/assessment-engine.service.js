/**
 * AssessmentEngineService — ADStrike
 *
 * Orchestrates a complete security assessment run: discovers in-scope assets,
 * validates attack paths for every asset that has one, and computes aggregated
 * risk metrics. Returns a structured AssessmentRunResult that higher-level tools
 * (OrchestrateTools) and widgets can format directly.
 *
 * Design notes:
 *   - Stateless: holds no mutable instance state. Every runAssessment() call is
 *     fully self-contained and safe to call concurrently.
 *   - Delegate, don't duplicate: all data access goes through AdStrikeDataService,
 *     which in turn delegates to the registered IAssessmentProvider. This service
 *     never reads fixture files or queries directories itself.
 *   - Sorted output: validated paths are sorted (exploitable first, then assetId)
 *     so callers get deterministic results regardless of provider insertion order.
 */
var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
var __metadata = (this && this.__metadata) || function (k, v) {
    if (typeof Reflect === "object" && typeof Reflect.metadata === "function") return Reflect.metadata(k, v);
};
import { Injectable } from '@nitrostack/core';
import { AdStrikeDataService } from './adstrike-data.service.js';
let AssessmentEngineService = class AssessmentEngineService {
    dataService;
    constructor(dataService) {
        this.dataService = dataService;
    }
    // ===========================================================================
    // Public API
    // ===========================================================================
    /**
     * Run a complete assessment against the given request scope.
     *
     * Phase 1 — Discovery: finds all assets matching the requested scope / type /
     *   assessment id combination via the registered IAssessmentProvider.
     *
     * Phase 2 — Path validation: for every discovered asset that has a registered
     *   attack path, retrieves and normalizes the full path detail (steps, MITRE
     *   tags, confidence, impact).
     *
     * Phase 3 — Summarize: aggregates finding counts, exploitable path counts,
     *   overall risk tier, and de-duplicated MITRE technique ids.
     *
     * @param request - Scoped assessment request.
     * @returns Structured result ready for consumption by tools or widgets.
     */
    async runAssessment(request) {
        const startedAt = new Date().toISOString();
        // -------------------------------------------------------------------------
        // Phase 1: Resolve scope and discover assets
        // -------------------------------------------------------------------------
        const assessment = this.dataService.getAssessment(request.assessmentId);
        const resolvedScope = request.scope ?? assessment?.scope;
        const assets = this.dataService.findAssetsByScope(resolvedScope, request.type, request.assessmentId);
        // -------------------------------------------------------------------------
        // Phase 2: Validate attack paths for discovered assets
        // -------------------------------------------------------------------------
        const discoveredIds = new Set(assets.map((a) => a.id));
        const pathAssetIds = this.dataService
            .getAttackPathAssetIds()
            .filter((id) => discoveredIds.has(id));
        const validatedPaths = [];
        for (const assetId of pathAssetIds) {
            const asset = this.dataService.getAsset(assetId);
            const attackPath = this.dataService.getAttackPath(assetId);
            if (!attackPath) {
                // Path was listed by the provider but not retrievable — surface clearly.
                validatedPaths.push({
                    assetId,
                    hostname: asset?.hostname ?? assetId,
                    exploitable: false,
                    message: asset
                        ? `No exploitable attack path validated for ${asset.hostname}.`
                        : `Asset ${assetId} was not found in scope.`
                });
                continue;
            }
            validatedPaths.push({
                assetId,
                hostname: asset?.hostname ?? assetId,
                exploitable: attackPath.exploitable,
                confidence: attackPath.confidence,
                title: attackPath.title,
                summary: attackPath.summary,
                steps: attackPath.steps,
                mitreTags: attackPath.mitreTags,
                findingIds: attackPath.findingIds,
                impact: attackPath.impact
            });
        }
        // Exploitable paths first, then alphabetical by assetId for determinism.
        validatedPaths.sort((a, b) => {
            if (a.exploitable !== b.exploitable)
                return a.exploitable ? -1 : 1;
            return a.assetId.localeCompare(b.assetId);
        });
        // -------------------------------------------------------------------------
        // Phase 3: Compute aggregated summary
        // -------------------------------------------------------------------------
        const summary = this.buildSummary(request.assessmentId, assets.length, validatedPaths);
        return {
            assessmentId: request.assessmentId,
            scope: resolvedScope ?? 'all',
            type: request.type,
            startedAt,
            completedAt: new Date().toISOString(),
            assets,
            validatedPaths,
            summary
        };
    }
    // ===========================================================================
    // Private helpers
    // ===========================================================================
    /**
     * Aggregate findings and path data into a single AssessmentSummary.
     *
     * @param assessmentId - Used to scope the findings query.
     * @param totalAssets  - Count of discovered assets (from Phase 1).
     * @param validatedPaths - Path results from Phase 2.
     */
    buildSummary(assessmentId, totalAssets, validatedPaths) {
        const findings = this.dataService.getFindings(assessmentId);
        const criticalFindings = findings.filter((f) => f.severity === 'critical').length;
        const highFindings = findings.filter((f) => f.severity === 'high').length;
        const mediumFindings = findings.filter((f) => f.severity === 'medium').length;
        const lowFindings = findings.filter((f) => f.severity === 'low' || f.severity === 'info').length;
        const exploitablePaths = validatedPaths.filter((p) => p.exploitable).length;
        // De-duplicate MITRE techniques across all findings and validated paths.
        const mitreSet = new Set([
            ...findings.flatMap((f) => f.mitreTags ?? []),
            ...validatedPaths.flatMap((p) => p.mitreTags ?? [])
        ]);
        return {
            totalAssets,
            exploitablePaths,
            criticalFindings,
            highFindings,
            mediumFindings,
            lowFindings,
            overallRisk: this.computeRiskLevel(criticalFindings, highFindings, exploitablePaths),
            mitreTechniques: [...mitreSet].sort()
        };
    }
    /**
     * Derive overall risk tier from aggregated finding counts and exploitable paths.
     *
     * Tiering logic:
     *   critical = at least one critical finding AND at least one exploitable path
     *              (a vulnerability with a validated attack vector)
     *   high     = critical findings without a live path, OR live paths without
     *              critical findings
     *   medium   = only high-severity findings, no critical, no exploitable paths
     *   low      = no concerning signals
     */
    computeRiskLevel(criticalFindings, highFindings, exploitablePaths) {
        if (criticalFindings > 0 && exploitablePaths > 0)
            return 'critical';
        if (criticalFindings > 0)
            return 'high';
        if (exploitablePaths > 0)
            return 'high';
        if (highFindings > 0)
            return 'medium';
        return 'low';
    }
};
AssessmentEngineService = __decorate([
    Injectable({ deps: [AdStrikeDataService] }),
    __metadata("design:paramtypes", [AdStrikeDataService])
], AssessmentEngineService);
export { AssessmentEngineService };
//# sourceMappingURL=assessment-engine.service.js.map