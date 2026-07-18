import { ExecutionContext } from '@nitrostack/core';
import { AssessTools } from '../assess/assess.tools.js';
import { ReportTools } from '../report/report.tools.js';
import { AdStrikeDataService } from '../assess/adstrike-data.service.js';
export declare class OrchestrateTools {
    private readonly assessTools;
    private readonly reportTools;
    private readonly dataService;
    constructor(assessTools: AssessTools, reportTools: ReportTools, dataService: AdStrikeDataService);
    runRedTeamAssessment(input: {
        assessmentId: string;
        scope?: string;
        type?: string;
        primaryFindingId?: string;
    }, ctx: ExecutionContext): Promise<{
        assessmentId: string;
        scope: string | null;
        workflow: ({
            step: number;
            name: string;
            status: string;
            count: number;
            validated?: undefined;
            exploitable?: undefined;
            found?: undefined;
            nodes?: undefined;
            edges?: undefined;
            techniques?: undefined;
            score?: undefined;
            level?: undefined;
            plans?: undefined;
            primaryFindingId?: undefined;
        } | {
            step: number;
            name: string;
            status: string;
            validated: number;
            exploitable: number;
            count?: undefined;
            found?: undefined;
            nodes?: undefined;
            edges?: undefined;
            techniques?: undefined;
            score?: undefined;
            level?: undefined;
            plans?: undefined;
            primaryFindingId?: undefined;
        } | {
            step: number;
            name: string;
            status: string;
            found: boolean;
            count?: undefined;
            validated?: undefined;
            exploitable?: undefined;
            nodes?: undefined;
            edges?: undefined;
            techniques?: undefined;
            score?: undefined;
            level?: undefined;
            plans?: undefined;
            primaryFindingId?: undefined;
        } | {
            step: number;
            name: string;
            status: string;
            nodes: number;
            edges: number;
            count?: undefined;
            validated?: undefined;
            exploitable?: undefined;
            found?: undefined;
            techniques?: undefined;
            score?: undefined;
            level?: undefined;
            plans?: undefined;
            primaryFindingId?: undefined;
        } | {
            step: number;
            name: string;
            status: string;
            techniques: number;
            count?: undefined;
            validated?: undefined;
            exploitable?: undefined;
            found?: undefined;
            nodes?: undefined;
            edges?: undefined;
            score?: undefined;
            level?: undefined;
            plans?: undefined;
            primaryFindingId?: undefined;
        } | {
            step: number;
            name: string;
            status: string;
            score: number;
            level: string;
            count?: undefined;
            validated?: undefined;
            exploitable?: undefined;
            found?: undefined;
            nodes?: undefined;
            edges?: undefined;
            techniques?: undefined;
            plans?: undefined;
            primaryFindingId?: undefined;
        } | {
            step: number;
            name: string;
            status: string;
            count?: undefined;
            validated?: undefined;
            exploitable?: undefined;
            found?: undefined;
            nodes?: undefined;
            edges?: undefined;
            techniques?: undefined;
            score?: undefined;
            level?: undefined;
            plans?: undefined;
            primaryFindingId?: undefined;
        } | {
            step: number;
            name: string;
            status: string;
            plans: number;
            primaryFindingId: string;
            count?: undefined;
            validated?: undefined;
            exploitable?: undefined;
            found?: undefined;
            nodes?: undefined;
            edges?: undefined;
            techniques?: undefined;
            score?: undefined;
            level?: undefined;
        })[];
        discovery: {
            scope: string;
            type: string;
            assessmentId: string | null;
            count: number;
            assets: import("../assess/adstrike-data.service.js").AdAsset[];
        };
        validatedPaths: Record<string, unknown>[];
        chain: {
            assessmentId: string;
            found: boolean;
            message: string;
            title?: undefined;
            startPrivilege?: undefined;
            endPrivilege?: undefined;
            overallRisk?: undefined;
            stepCount?: undefined;
            nodes?: undefined;
            mitreTags?: undefined;
            summary?: undefined;
        } | {
            assessmentId: string;
            found: boolean;
            title: string;
            startPrivilege: string;
            endPrivilege: string;
            overallRisk: string;
            stepCount: number;
            nodes: import("../assess/adstrike-data.service.js").ChainNode[];
            mitreTags: string[];
            summary: string;
            message?: undefined;
        };
        attackGraph: {
            assessmentId: string;
            nodeCount: number;
            edgeCount: number;
            nodes: {
                id: string;
                kind: "asset" | "chain-step";
                label: string;
                assetId?: string;
                riskLevel?: string;
                step?: number;
                mitre?: string[];
            }[];
            edges: {
                from: string;
                to: string;
                label: string;
                mitre?: string;
            }[];
            exploitablePathCount: number;
        };
        mitreMapping: {
            techniqueCount: number;
            techniques: {
                techniqueId: string;
                techniqueName?: string;
                findingIds: string[];
                assetIds: string[];
            }[];
        };
        businessRisk: {
            score: number;
            level: string;
            findingCount: number;
            criticalFindings: number;
            highFindings: number;
            exploitablePaths: number;
            chainOverallRisk: string | null | undefined;
            narrative: string;
        };
        executiveReport: {
            title: string;
            assessmentId: string;
            scope: string;
            authorizedBy: string;
            status: string;
            startedAt: string | null;
            headline: string;
            keyMetrics: {
                assetsDiscovered: number;
                exploitablePaths: number;
                findings: number;
                criticalFindings: number;
                mitreTechniques: number;
                chainRisk: string | undefined;
            };
            topRisks: {
                id: string;
                title: string;
                severity: string;
                cvss: number;
                assetId: string;
                hostname: string;
                affectedObject: any;
                mitreTechnique: any;
            }[];
            attackNarrative: string | undefined;
            recommendedPriority: string;
            residualOutlook: string;
        };
        technicalReport: {
            assessmentId: string;
            scope: string;
            discovery: {
                count: number;
                assets: {
                    id: string;
                    hostname: string;
                    type: string;
                    riskLevel: string;
                    riskScore: number;
                    findingCount: number;
                }[];
            };
            validatedPaths: Record<string, unknown>[];
            correlatedChain: {
                assessmentId: string;
                found: boolean;
                message: string;
                title?: undefined;
                startPrivilege?: undefined;
                endPrivilege?: undefined;
                overallRisk?: undefined;
                stepCount?: undefined;
                nodes?: undefined;
                mitreTags?: undefined;
                summary?: undefined;
            } | {
                assessmentId: string;
                found: boolean;
                title: string;
                startPrivilege: string;
                endPrivilege: string;
                overallRisk: string;
                stepCount: number;
                nodes: import("../assess/adstrike-data.service.js").ChainNode[];
                mitreTags: string[];
                summary: string;
                message?: undefined;
            };
            attackGraph: {
                assessmentId: string;
                nodeCount: number;
                edgeCount: number;
                nodes: {
                    id: string;
                    kind: "asset" | "chain-step";
                    label: string;
                    assetId?: string;
                    riskLevel?: string;
                    step?: number;
                    mitre?: string[];
                }[];
                edges: {
                    from: string;
                    to: string;
                    label: string;
                    mitre?: string;
                }[];
                exploitablePathCount: number;
            };
            mitreMapping: {
                techniqueCount: number;
                techniques: {
                    techniqueId: string;
                    techniqueName?: string;
                    findingIds: string[];
                    assetIds: string[];
                }[];
            };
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
                hostname: string;
            }[];
            remediationPlans: Record<string, unknown>[];
        };
        primaryRemediation: Record<string, unknown>;
        remediationPlans: Record<string, unknown>[];
    }>;
}
//# sourceMappingURL=orchestrate.tools.d.ts.map