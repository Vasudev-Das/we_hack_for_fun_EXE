/**
 * MockAssessmentProvider — ADStrike
 *
 * File-backed IAssessmentProvider implementation. Reads fixtures/assets.json
 * once at construction time and serves all data-access calls from memory.
 *
 * This is the current (and default) production provider. It is used for local
 * development, automated tests, and lab demonstrations that do not require a
 * live Active Directory connection.
 *
 * Path resolution: three candidates are tried in order so the server works
 * whether started from the project root (process.cwd()) or run from the
 * compiled dist/ output directory.
 *
 * Swapping providers:
 *   - Create a class in this directory that implements IAssessmentProvider.
 *   - Register it in AssessModule providers list in place of this class.
 *   - Update AdStrikeDataService's @Injectable({ deps: [...] }) to match.
 *   - This file should not need to change.
 */
import type { IAssessmentProvider, AdAsset, AttackPath, Chain, Remediation, Assessment, Finding } from './assessment-provider.interface.js';
/** Raw structure of fixtures/assets.json. Internal to this provider. */
interface AdStrikeFixtureData {
    assessments: Assessment[];
    assets: AdAsset[];
    attackPaths: Record<string, AttackPath>;
    findings: Finding[];
    chains: Record<string, Chain>;
    remediations: Record<string, Remediation>;
}
export declare class MockAssessmentProvider implements IAssessmentProvider {
    readonly providerName = "mock-fixture";
    private data;
    constructor();
    setLdapData(newData: AdStrikeFixtureData): void;
    getAssets(): AdAsset[];
    findAssetsByScope(scope?: string, type?: string, assessmentId?: string): AdAsset[];
    getAsset(assetId: string): AdAsset | undefined;
    getAttackPath(assetId: string): AttackPath | undefined;
    getAttackPathAssetIds(): string[];
    getChain(assessmentId: string): Chain | undefined;
    getRemediation(findingId: string): Remediation | undefined;
    getAssessment(assessmentId: string): Assessment | undefined;
    getFindings(assessmentId?: string): Finding[];
    getFinding(findingId: string): Finding | undefined;
    getRemediationIdsForAssessment(assessmentId: string): string[];
}
export {};
//# sourceMappingURL=mock.provider.d.ts.map