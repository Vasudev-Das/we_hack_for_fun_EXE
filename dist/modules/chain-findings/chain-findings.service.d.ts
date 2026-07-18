export interface ChainFindingsResult {
    attackChain: string[];
    affectedAssets: string[];
    risk: string;
    confidence: number;
}
export declare class ChainFindingsService {
    correlateFindings(findings: any[]): ChainFindingsResult[];
}
//# sourceMappingURL=chain-findings.service.d.ts.map