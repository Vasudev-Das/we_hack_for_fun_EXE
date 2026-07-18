/**
 * ReportEngineService — ADStrike
 *
 * Compiles the outputs of the Assessment Engine, Attack Graph Engine,
 * MITRE ATT&CK Mapper, and Remediation Engine into a single, unified,
 * structured JSON report.
 */
import { AdStrikeDataService } from '../assess/adstrike-data.service.js';
import { AssessmentEngineService } from '../assess/assessment-engine.service.js';
import { GraphBuilderService } from '../attack-graph/graph-builder.service.js';
import { MitreMapperService } from '../mitre/mitre-mapper.service.js';
import { RemediationEngineService } from '../remediation/remediation-engine.service.js';
import type { AssessmentReport, ReportGenerateRequest } from './report-engine.types.js';
export declare class ReportEngineService {
    private readonly dataService;
    private readonly assessmentEngine;
    private readonly graphBuilder;
    private readonly mitreMapper;
    private readonly remediationEngine;
    constructor(dataService: AdStrikeDataService, assessmentEngine: AssessmentEngineService, graphBuilder: GraphBuilderService, mitreMapper: MitreMapperService, remediationEngine: RemediationEngineService);
    /**
     * Orchestrates the complete generation of a structured JSON report.
     *
     * @param request - Parameters including assessment ID and filters.
     * @returns Structured JSON report.
     */
    generateReport(request: ReportGenerateRequest): Promise<AssessmentReport>;
    private deriveRiskLevel;
}
//# sourceMappingURL=report-engine.service.d.ts.map