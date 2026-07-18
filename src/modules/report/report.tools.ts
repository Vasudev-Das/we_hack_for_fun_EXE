import { ToolDecorator as Tool, Injectable, ExecutionContext, z } from '@nitrostack/core';
import { AdStrikeDataService } from '../assess/adstrike-data.service.js';
import { ReportEngineService } from './report-engine.service.js';

@Injectable({ deps: [AdStrikeDataService, ReportEngineService] })
export class ReportTools {
  constructor(
    private readonly dataService: AdStrikeDataService,
    private readonly reportEngine: ReportEngineService
  ) {}

  @Tool({
    name: 'chain-findings',
    description:
      'Correlate an assessment\u2019s findings into a privilege-escalation chain. Returns the ordered attack-graph nodes from initial foothold to domain dominance with MITRE ATT&CK mapping.',
    inputSchema: z.object({
      assessmentId: z.string().describe('The assessment id to chain, e.g. "ASMT-2026-0714"')
    })
  })
  async chainFindings(input: { assessmentId: string }, ctx: ExecutionContext) {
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

  @Tool({
    name: 'remediation-plan',
    description:
      'Generate a prioritized remediation plan for a specific finding, including ordered fixes with owners/ETAs and a simulated impact on the attack chain and risk score.',
    inputSchema: z.object({
      findingId: z.string().describe('The finding id to remediate, e.g. "FND-1042"')
    })
  })
  async remediationPlan(input: { findingId: string }, ctx: ExecutionContext) {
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

  @Tool({
    name: 'generate-assessment-report',
    description:
      'Generate a complete, prioritized, and structured assessment report in JSON format, incorporating Executive Summary, Technical Findings, MITRE Mapping, Attack Paths, Risk Summary, and Remediation Plan.',
    inputSchema: z.object({
      assessmentId: z.string().describe('The assessment id, e.g. "ASMT-2026-0714"'),
      scope: z.string().optional().describe('Optional AD domain scope override'),
      type: z.enum(['domain-controller', 'certificate-authority', 'member-server', 'workstation']).optional().describe('Optional asset-type filter'),
      minimumRemediationPriority: z.enum(['P0', 'P1', 'P2', 'P3']).optional().describe('Minimum priority for remediation recommendations')
    })
  })
  async generateAssessmentReport(
    input: {
      assessmentId: string;
      scope?: string;
      type?: string;
      minimumRemediationPriority?: 'P0' | 'P1' | 'P2' | 'P3';
    },
    ctx: ExecutionContext
  ) {
    ctx.logger.info('Generating assessment report', input);
    return this.reportEngine.generateReport({
      assessmentId: input.assessmentId,
      scope: input.scope,
      type: input.type,
      minimumRemediationPriority: input.minimumRemediationPriority
    });
  }
}

