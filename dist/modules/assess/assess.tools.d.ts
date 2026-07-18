import { ExecutionContext } from '@nitrostack/core';
import { AdStrikeDataService } from './adstrike-data.service.js';
import { LdapService } from '../ldap/ldap.service.js';
import { AssessmentEngineService } from './assessment-engine.service.js';
export declare class AssessTools {
    private readonly dataService;
    private readonly ldapService;
    private readonly assessmentEngine;
    constructor(dataService: AdStrikeDataService, ldapService: LdapService, assessmentEngine: AssessmentEngineService);
    discoverAssets(input: {
        scope?: string;
        type?: string;
        assessmentId?: string;
    }, ctx: ExecutionContext): Promise<{
        scope: string;
        type: string;
        assessmentId: string | null;
        count: number;
        assets: import("./adstrike-data.service.js").AdAsset[];
    }>;
    validatePath(input: {
        assetId: string;
        assessmentId?: string;
    }, ctx: ExecutionContext): Promise<{
        assetId: string;
        assessmentId: string;
        exploitable: boolean;
        message: string;
        hostname?: undefined;
        confidence?: undefined;
        title?: undefined;
        summary?: undefined;
        steps?: undefined;
        mitreTags?: undefined;
        findingIds?: undefined;
        impact?: undefined;
    } | {
        assetId: string;
        exploitable: boolean;
        message: string;
        assessmentId?: undefined;
        hostname?: undefined;
        confidence?: undefined;
        title?: undefined;
        summary?: undefined;
        steps?: undefined;
        mitreTags?: undefined;
        findingIds?: undefined;
        impact?: undefined;
    } | {
        assetId: string;
        hostname: string;
        exploitable: boolean;
        confidence: string;
        title: string;
        summary: string;
        steps: import("./adstrike-data.service.js").AttackPathStep[];
        mitreTags: string[];
        findingIds: string[];
        impact: string;
        assessmentId?: undefined;
        message?: undefined;
    }>;
    runLdapAssessment(input: {
        assessmentId: string;
    }, ctx: ExecutionContext): Promise<{
        assessmentId: string;
        scope: string;
        summary: {
            totalAssets: number;
            totalFindings: number;
            criticalFindings: number;
            highFindings: number;
            mediumFindings: number;
            lowFindings: number;
            riskScore: number;
        };
        assets: {
            id: string;
            hostname: string;
            type: string;
            riskLevel: string;
            riskScore: number;
        }[];
        findings: {
            id: string;
            assetId: string;
            title: string;
            severity: string;
            cvss: number;
            mitreTags: string[];
            description: string;
            affectedObject: any;
            mitreTechnique: any;
            remediation: any;
        }[];
    }>;
}
//# sourceMappingURL=assess.tools.d.ts.map