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
import { AdStrikeDataService } from './adstrike-data.service.js';
import { LdapService } from '../ldap/ldap.service.js';
import type { AssessmentRequest, AssessmentRunResult } from './assessment-engine.types.js';
export declare class AssessmentEngineService {
    private readonly dataService;
    private readonly ldapService;
    constructor(dataService: AdStrikeDataService, ldapService: LdapService);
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
    runAssessment(request: AssessmentRequest): Promise<AssessmentRunResult>;
    /**
     * Aggregate findings and path data into a single AssessmentSummary.
     *
     * @param assessmentId - Used to scope the findings query.
     * @param totalAssets  - Count of discovered assets (from Phase 1).
     * @param validatedPaths - Path results from Phase 2.
     */
    private buildSummary;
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
    private computeRiskLevel;
}
//# sourceMappingURL=assessment-engine.service.d.ts.map