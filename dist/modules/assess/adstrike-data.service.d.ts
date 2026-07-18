/**
 * AdStrikeDataService — ADStrike
 *
 * Public-facing data service for the assess module. All downstream consumers
 * (AttackGraphService, ReportTools, OrchestrateTools, AssessTools,
 * AssessmentEngineService) depend on this class — its public method signatures
 * are frozen and must never be changed without a coordinated migration.
 *
 * This class is now a thin facade. All data-access logic has moved into the
 * registered IAssessmentProvider implementation (currently MockAssessmentProvider).
 * To swap in a different provider (LDAP, BloodHound), change AssessModule's
 * providers array and update the deps array on this decorator accordingly.
 *
 * Domain types are re-exported verbatim from assessment-provider.interface.ts
 * so that every existing import statement throughout the codebase continues to
 * resolve without modification:
 *
 *   import { AdStrikeDataService, type AdAsset, type Chain } from
 *     '../assess/adstrike-data.service.js';   <- still valid
 */
import { MockAssessmentProvider } from './providers/mock.provider.js';
export type { AdAsset, AttackPath, AttackPathStep, Chain, ChainNode, Remediation, RemediationFix, SimulatedImpact, Finding, Assessment, IAssessmentProvider } from './providers/assessment-provider.interface.js';
export declare class AdStrikeDataService {
    private readonly provider;
    constructor(provider: MockAssessmentProvider);
    getAssets(): import("./providers/assessment-provider.interface.js").AdAsset[];
    findAssetsByScope(scope?: string, type?: string, assessmentId?: string): import("./providers/assessment-provider.interface.js").AdAsset[];
    getAsset(assetId: string): import("./providers/assessment-provider.interface.js").AdAsset | undefined;
    getAttackPath(assetId: string): import("./providers/assessment-provider.interface.js").AttackPath | undefined;
    getAttackPathAssetIds(): string[];
    getChain(assessmentId: string): import("./providers/assessment-provider.interface.js").Chain | undefined;
    getRemediation(findingId: string): import("./providers/assessment-provider.interface.js").Remediation | undefined;
    getAssessment(assessmentId: string): import("./providers/assessment-provider.interface.js").Assessment | undefined;
    getFindings(assessmentId?: string): import("./providers/assessment-provider.interface.js").Finding[];
    getFinding(findingId: string): import("./providers/assessment-provider.interface.js").Finding | undefined;
    getRemediationIdsForAssessment(assessmentId: string): string[];
    setLdapData(newData: any): void;
}
//# sourceMappingURL=adstrike-data.service.d.ts.map