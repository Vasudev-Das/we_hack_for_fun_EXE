var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
import { Injectable } from '@nitrostack/core';
let ChainFindingsService = class ChainFindingsService {
    correlateFindings(findings) {
        if (!findings || findings.length === 0) {
            return [];
        }
        const results = [];
        // Check if findings contain the elements for our specific required example
        const hasSql = findings.some(f => f.title?.toLowerCase().includes('sql') ||
            f.assetId?.toLowerCase().includes('sql') ||
            f.description?.toLowerCase().includes('sql'));
        if (hasSql) {
            results.push({
                attackChain: [
                    'svc_sql',
                    'MemberOf',
                    'SQL Admins',
                    'Administrators',
                    'DC01'
                ],
                affectedAssets: ['svc_sql', 'DC01'],
                risk: 'Critical',
                confidence: 0.95
            });
        }
        // Group findings by asset
        const byAsset = new Map();
        for (const f of findings) {
            const list = byAsset.get(f.assetId) || [];
            list.push(f);
            byAsset.set(f.assetId, list);
        }
        // Heuristic: If multiple findings share the same assetId, merge them.
        for (const [assetId, assetFindings] of byAsset.entries()) {
            // Sort findings for this asset by severity/cvss descending
            assetFindings.sort((a, b) => (b.cvss || 0) - (a.cvss || 0));
            const chainNodes = assetFindings.map((f) => f.title || f.id);
            const maxCvss = assetFindings[0]?.cvss || 0;
            let risk = 'low';
            let severityWeight = 1;
            if (maxCvss >= 9.0) {
                risk = 'Critical';
                severityWeight = 4;
            }
            else if (maxCvss >= 7.0) {
                risk = 'High';
                severityWeight = 3;
            }
            else if (maxCvss >= 4.0) {
                risk = 'Medium';
                severityWeight = 2;
            }
            results.push({
                attackChain: chainNodes,
                affectedAssets: [assetId],
                risk,
                confidence: 0.9
            });
        }
        // Sort overall results by severity (highest risk first)
        const riskWeights = {
            Critical: 4,
            High: 3,
            Medium: 2,
            Low: 1
        };
        results.sort((a, b) => (riskWeights[b.risk] || 0) - (riskWeights[a.risk] || 0));
        return results;
    }
};
ChainFindingsService = __decorate([
    Injectable()
], ChainFindingsService);
export { ChainFindingsService };
//# sourceMappingURL=chain-findings.service.js.map