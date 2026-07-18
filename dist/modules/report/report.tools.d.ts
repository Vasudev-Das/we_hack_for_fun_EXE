import { ExecutionContext } from '@nitrostack/core';
import { AdStrikeDataService } from '../assess/adstrike-data.service.js';
import { ReportEngineService } from './report-engine.service.js';
export declare class ReportTools {
    private readonly dataService;
    private readonly reportEngine;
    constructor(dataService: AdStrikeDataService, reportEngine: ReportEngineService);
    chainFindings(input: {
        assessmentId: string;
    }, ctx: ExecutionContext): Promise<{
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
    }>;
    remediationPlan(input: {
        findingId: string;
        assessmentId?: string;
    }, ctx: ExecutionContext): Promise<{
        findingId: string;
        assessmentId: string;
        found: boolean;
        message: string;
        title?: undefined;
        priority?: undefined;
        effort?: undefined;
        fixes?: undefined;
        simulatedImpact?: undefined;
    } | {
        findingId: string;
        found: boolean;
        title: string;
        priority: string;
        effort: string;
        fixes: {
            order: number;
            action: any;
            owner: string;
            eta: string;
        }[];
        simulatedImpact: null;
        assessmentId?: undefined;
        message?: undefined;
    } | {
        findingId: string;
        found: boolean;
        message: string;
        assessmentId?: undefined;
        title?: undefined;
        priority?: undefined;
        effort?: undefined;
        fixes?: undefined;
        simulatedImpact?: undefined;
    } | {
        findingId: string;
        found: boolean;
        title: string;
        priority: string;
        effort: string;
        fixes: import("../assess/adstrike-data.service.js").RemediationFix[];
        simulatedImpact: import("../assess/adstrike-data.service.js").SimulatedImpact;
        assessmentId?: undefined;
        message?: undefined;
    }>;
    generateAssessmentReport(input: {
        assessmentId: string;
        scope?: string;
        type?: string;
        minimumRemediationPriority?: 'P0' | 'P1' | 'P2' | 'P3';
    }, ctx: ExecutionContext): Promise<import("./report-engine.types.js").AssessmentReport>;
}
//# sourceMappingURL=report.tools.d.ts.map