var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
var __metadata = (this && this.__metadata) || function (k, v) {
    if (typeof Reflect === "object" && typeof Reflect.metadata === "function") return Reflect.metadata(k, v);
};
import { ToolDecorator as Tool, Injectable, z } from '@nitrostack/core';
import { AdStrikeDataService } from '../assess/adstrike-data.service.js';
import { ReportEngineService } from './report-engine.service.js';
let ReportTools = class ReportTools {
    dataService;
    reportEngine;
    constructor(dataService, reportEngine) {
        this.dataService = dataService;
        this.reportEngine = reportEngine;
    }
    async chainFindings(input, ctx) {
        ctx.logger.info('Chaining findings', input);
        const chain = this.dataService.getChain(input.assessmentId);
        if (!chain) {
            return {
                assessmentId: input.assessmentId,
                found: false,
                message: `No privilege-escalation chain found for assessment ${input.assessmentId}.`
            };
        }
        return {
            assessmentId: input.assessmentId,
            found: true,
            title: chain.title,
            startPrivilege: chain.startPrivilege,
            endPrivilege: chain.endPrivilege,
            overallRisk: chain.overallRisk,
            stepCount: chain.nodes.length,
            nodes: chain.nodes,
            mitreTags: chain.mitreTags,
            summary: chain.summary
        };
    }
    async remediationPlan(input, ctx) {
        ctx.logger.info('Building remediation plan', input);
        const rem = this.dataService.getRemediation(input.findingId);
        if (!rem) {
            return {
                findingId: input.findingId,
                found: false,
                message: `No remediation plan available for finding ${input.findingId}.`
            };
        }
        return {
            findingId: input.findingId,
            found: true,
            title: rem.title,
            priority: rem.priority,
            effort: rem.effort,
            fixes: rem.fixes,
            simulatedImpact: rem.simulatedImpact
        };
    }
    async generateAssessmentReport(input, ctx) {
        ctx.logger.info('Generating assessment report', input);
        return this.reportEngine.generateReport({
            assessmentId: input.assessmentId,
            scope: input.scope,
            type: input.type,
            minimumRemediationPriority: input.minimumRemediationPriority
        });
    }
};
__decorate([
    Tool({
        name: 'chain-findings',
        description: 'Correlate an assessment\u2019s findings into a privilege-escalation chain. Returns the ordered attack-graph nodes from initial foothold to domain dominance with MITRE ATT&CK mapping.',
        inputSchema: z.object({
            assessmentId: z.string().describe('The assessment id to chain, e.g. "ASMT-2026-0714"')
        })
    }),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [Object, Object]),
    __metadata("design:returntype", Promise)
], ReportTools.prototype, "chainFindings", null);
__decorate([
    Tool({
        name: 'remediation-plan',
        description: 'Generate a prioritized remediation plan for a specific finding, including ordered fixes with owners/ETAs and a simulated impact on the attack chain and risk score.',
        inputSchema: z.object({
            findingId: z.string().describe('The finding id to remediate, e.g. "FND-1042"')
        })
    }),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [Object, Object]),
    __metadata("design:returntype", Promise)
], ReportTools.prototype, "remediationPlan", null);
__decorate([
    Tool({
        name: 'generate-assessment-report',
        description: 'Generate a complete, prioritized, and structured assessment report in JSON format, incorporating Executive Summary, Technical Findings, MITRE Mapping, Attack Paths, Risk Summary, and Remediation Plan.',
        inputSchema: z.object({
            assessmentId: z.string().describe('The assessment id, e.g. "ASMT-2026-0714"'),
            scope: z.string().optional().describe('Optional AD domain scope override'),
            type: z.enum(['domain-controller', 'certificate-authority', 'member-server', 'workstation']).optional().describe('Optional asset-type filter'),
            minimumRemediationPriority: z.enum(['P0', 'P1', 'P2', 'P3']).optional().describe('Minimum priority for remediation recommendations')
        })
    }),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [Object, Object]),
    __metadata("design:returntype", Promise)
], ReportTools.prototype, "generateAssessmentReport", null);
ReportTools = __decorate([
    Injectable({ deps: [AdStrikeDataService, ReportEngineService] }),
    __metadata("design:paramtypes", [AdStrikeDataService,
        ReportEngineService])
], ReportTools);
export { ReportTools };
//# sourceMappingURL=report.tools.js.map