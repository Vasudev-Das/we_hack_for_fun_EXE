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
import { AssessTools } from '../assess/assess.tools.js';
import { ReportTools } from '../report/report.tools.js';
import { AdStrikeDataService } from '../assess/adstrike-data.service.js';
const SEVERITY_WEIGHT = {
    critical: 1.0,
    high: 0.75,
    medium: 0.5,
    low: 0.25,
    info: 0.1
};
const RISK_LEVEL_WEIGHT = {
    critical: 1.0,
    high: 0.8,
    medium: 0.5,
    low: 0.25
};
let OrchestrateTools = class OrchestrateTools {
    assessTools;
    reportTools;
    dataService;
    constructor(assessTools, reportTools, dataService) {
        this.assessTools = assessTools;
        this.reportTools = reportTools;
        this.dataService = dataService;
    }
    async runRedTeamAssessment(input, ctx) {
        ctx.logger.info('Starting red-team assessment orchestration', input);
        const assessment = this.dataService.getAssessment(input.assessmentId);
        const scope = input.scope ?? assessment?.scope;
        // 1. Discover Active Directory assets (reuse discover-assets)
        const discovery = await this.assessTools.discoverAssets({ scope, type: input.type, assessmentId: input.assessmentId }, ctx);
        // 2. Validate attack paths for assets discovered in this assessment only
        // Uses real asset IDs from discovery — never hardcoded values
        const discoveredAssetIds = discovery.assets.map((a) => a.id);
        const validatedPaths = [];
        for (const assetId of discoveredAssetIds) {
            const pathResult = await this.assessTools.validatePath({ assetId, assessmentId: input.assessmentId }, ctx);
            // Only include assets that have an actual path result (exploitable or not)
            if (pathResult && typeof pathResult.exploitable !== 'undefined') {
                validatedPaths.push(pathResult);
            }
        }
        const exploitablePaths = validatedPaths.filter((p) => p.exploitable === true);
        // 3. Correlate findings (reuse chain-findings)
        const chain = await this.reportTools.chainFindings({ assessmentId: input.assessmentId }, ctx);
        // 4. Generate attack graph from validated paths + chain nodes (compose only)
        const graphNodes = [];
        const graphEdges = [];
        for (const asset of discovery.assets) {
            graphNodes.push({
                id: `asset:${asset.id}`,
                kind: 'asset',
                label: asset.hostname,
                assetId: asset.id,
                riskLevel: asset.riskLevel
            });
        }
        if (chain.found && Array.isArray(chain.nodes)) {
            for (const node of chain.nodes) {
                const nodeId = `chain:${node.step}`;
                graphNodes.push({
                    id: nodeId,
                    kind: 'chain-step',
                    label: node.action ?? node.finding,
                    assetId: node.assetId,
                    step: node.step,
                    mitre: node.mitre
                });
                if (node.step > 1) {
                    graphEdges.push({
                        from: `chain:${node.step - 1}`,
                        to: nodeId,
                        label: 'escalates-to',
                        mitre: node.mitre?.[0]
                    });
                }
                graphEdges.push({
                    from: nodeId,
                    to: `asset:${node.assetId}`,
                    label: 'targets'
                });
            }
        }
        for (const path of exploitablePaths) {
            const steps = path.steps ?? [];
            for (let i = 0; i < steps.length - 1; i++) {
                graphEdges.push({
                    from: `path:${path.assetId}:step:${steps[i].order}`,
                    to: `path:${path.assetId}:step:${steps[i + 1].order}`,
                    label: steps[i].action,
                    mitre: steps[i].mitre
                });
            }
        }
        const attackGraph = {
            assessmentId: input.assessmentId,
            nodeCount: graphNodes.length,
            edgeCount: graphEdges.length,
            nodes: graphNodes,
            edges: graphEdges,
            exploitablePathCount: exploitablePaths.length
        };
        // 5. Map findings to MITRE ATT&CK (from fixture findings + chain/path tags — no scan logic)
        const findings = this.dataService.getFindings(input.assessmentId);
        const techniqueMap = new Map();
        for (const f of findings) {
            for (const tag of f.mitreTags ?? []) {
                const existing = techniqueMap.get(tag) ?? {
                    techniqueId: tag,
                    findingIds: [],
                    assetIds: []
                };
                if (!existing.findingIds.includes(f.id))
                    existing.findingIds.push(f.id);
                if (!existing.assetIds.includes(f.assetId))
                    existing.assetIds.push(f.assetId);
                techniqueMap.set(tag, existing);
            }
        }
        for (const path of exploitablePaths) {
            const steps = path.steps ?? [];
            for (const step of steps) {
                const existing = techniqueMap.get(step.mitre) ?? {
                    techniqueId: step.mitre,
                    findingIds: [],
                    assetIds: []
                };
                existing.techniqueName = existing.techniqueName ?? step.mitreName;
                if (path.assetId && !existing.assetIds.includes(String(path.assetId))) {
                    existing.assetIds.push(String(path.assetId));
                }
                techniqueMap.set(step.mitre, existing);
            }
        }
        if (chain.found && Array.isArray(chain.mitreTags)) {
            for (const tag of chain.mitreTags) {
                if (!techniqueMap.has(tag)) {
                    techniqueMap.set(tag, { techniqueId: tag, findingIds: [], assetIds: [] });
                }
            }
        }
        const mitreMapping = {
            techniqueCount: techniqueMap.size,
            techniques: Array.from(techniqueMap.values()).sort((a, b) => a.techniqueId.localeCompare(b.techniqueId))
        };
        // 6. Calculate business risk (severity × asset criticality — compose only)
        let weightedSum = 0;
        let weightTotal = 0;
        for (const f of findings) {
            const asset = this.dataService.getAsset(f.assetId);
            const sev = SEVERITY_WEIGHT[f.severity?.toLowerCase()] ?? 0.5;
            const crit = RISK_LEVEL_WEIGHT[asset?.riskLevel?.toLowerCase() ?? 'medium'] ?? 0.5;
            const score = (f.cvss ?? 5) * sev * crit;
            weightedSum += score;
            weightTotal += 10 * sev * crit;
        }
        const maxAssetRisk = discovery.assets.reduce((m, a) => Math.max(m, a.riskScore ?? 0), 0);
        const normalized = weightTotal > 0 ? Math.min(100, Math.round((weightedSum / weightTotal) * 100)) : 0;
        const businessRiskScore = Math.max(normalized, maxAssetRisk);
        const businessRiskLevel = businessRiskScore >= 90
            ? 'critical'
            : businessRiskScore >= 70
                ? 'high'
                : businessRiskScore >= 40
                    ? 'medium'
                    : 'low';
        const businessRisk = {
            score: businessRiskScore,
            level: businessRiskLevel,
            findingCount: findings.length,
            criticalFindings: findings.filter((f) => f.severity === 'critical').length,
            highFindings: findings.filter((f) => f.severity === 'high').length,
            exploitablePaths: exploitablePaths.length,
            chainOverallRisk: chain.found ? chain.overallRisk : null,
            narrative: chain.found
                ? `Business risk is ${businessRiskLevel} (${businessRiskScore}/100). ${chain.summary}`
                : `Business risk is ${businessRiskLevel} (${businessRiskScore}/100) based on ${findings.length} findings across ${discovery.count} assets.`
        };
        // 9 (prep): remediation plans — reuse remediation-plan for each finding with a plan
        const remediationIds = this.dataService.getRemediationIdsForAssessment(input.assessmentId);
        const primaryFindingId = input.primaryFindingId ??
            remediationIds[0] ??
            findings.sort((a, b) => (b.cvss ?? 0) - (a.cvss ?? 0))[0]?.id;
        const remediationPlans = [];
        for (const findingId of remediationIds) {
            const plan = await this.reportTools.remediationPlan({ findingId }, ctx);
            remediationPlans.push(plan);
        }
        const primaryRemediation = remediationPlans.find((p) => p.findingId === primaryFindingId) ??
            remediationPlans[0] ??
            (primaryFindingId
                ? await this.reportTools.remediationPlan({ findingId: primaryFindingId }, ctx)
                : { found: false, message: 'No remediation plan available for this assessment.' });
        // 7. Executive report (formatter over composed payload)
        const executiveReport = {
            title: assessment?.name ?? `Red Team Assessment ${input.assessmentId}`,
            assessmentId: input.assessmentId,
            scope: scope ?? 'unspecified',
            authorizedBy: assessment?.authorizedBy ?? 'unknown',
            status: assessment?.status ?? 'unknown',
            startedAt: assessment?.startedAt ?? null,
            headline: `Overall business risk: ${businessRisk.level.toUpperCase()} (${businessRisk.score}/100)`,
            keyMetrics: {
                assetsDiscovered: discovery.count,
                exploitablePaths: exploitablePaths.length,
                findings: findings.length,
                criticalFindings: businessRisk.criticalFindings,
                mitreTechniques: mitreMapping.techniqueCount,
                chainRisk: chain.found ? chain.overallRisk : 'n/a'
            },
            topRisks: findings
                .slice()
                .sort((a, b) => (b.cvss ?? 0) - (a.cvss ?? 0))
                .slice(0, 5)
                .map((f) => ({
                id: f.id,
                title: f.title,
                severity: f.severity,
                cvss: f.cvss,
                assetId: f.assetId,
                hostname: this.dataService.getAsset(f.assetId)?.hostname ?? f.assetId,
                affectedObject: f.affectedObject,
                mitreTechnique: f.mitreTechnique
            })),
            attackNarrative: chain.found
                ? chain.summary
                : 'No end-to-end privilege-escalation chain was correlated for this assessment.',
            recommendedPriority: primaryRemediation && primaryRemediation.title
                ? primaryRemediation.title
                : 'Prioritize critical findings with chain-breaking remediations.',
            residualOutlook: Array.isArray(remediationPlans) && remediationPlans.length > 0
                ? 'Applying P0 remediations is projected to break the primary escalation chain and materially reduce domain-compromise risk.'
                : 'Remediation catalog incomplete for this assessment — manual prioritization required.'
        };
        // 8. Technical report (formatter over composed payload)
        const technicalReport = {
            assessmentId: input.assessmentId,
            scope: scope ?? 'unspecified',
            discovery: {
                count: discovery.count,
                assets: discovery.assets.map((a) => ({
                    id: a.id,
                    hostname: a.hostname,
                    type: a.type,
                    riskLevel: a.riskLevel,
                    riskScore: a.riskScore,
                    findingCount: a.findingCount
                }))
            },
            validatedPaths: validatedPaths,
            correlatedChain: chain,
            attackGraph,
            mitreMapping,
            findings: findings.map((f) => ({
                id: f.id,
                assetId: f.assetId,
                title: f.title,
                severity: f.severity,
                cvss: f.cvss,
                mitreTags: f.mitreTags,
                description: f.description,
                affectedObject: f.affectedObject,
                mitreTechnique: f.mitreTechnique,
                remediation: f.remediation,
                hostname: this.dataService.getAsset(f.assetId)?.hostname ?? f.assetId
            })),
            remediationPlans
        };
        ctx.logger.info('Red-team assessment orchestration complete', {
            assessmentId: input.assessmentId,
            assets: discovery.count,
            paths: validatedPaths.length,
            risk: businessRisk.score
        });
        return {
            assessmentId: input.assessmentId,
            scope: scope ?? null,
            workflow: [
                { step: 1, name: 'discover-assets', status: 'completed', count: discovery.count },
                {
                    step: 2,
                    name: 'validate-path',
                    status: 'completed',
                    validated: validatedPaths.length,
                    exploitable: exploitablePaths.length
                },
                {
                    step: 3,
                    name: 'chain-findings',
                    status: chain.found ? 'completed' : 'empty',
                    found: chain.found
                },
                {
                    step: 4,
                    name: 'generate-attack-graph',
                    status: 'completed',
                    nodes: attackGraph.nodeCount,
                    edges: attackGraph.edgeCount
                },
                {
                    step: 5,
                    name: 'map-mitre-attack',
                    status: 'completed',
                    techniques: mitreMapping.techniqueCount
                },
                {
                    step: 6,
                    name: 'calculate-business-risk',
                    status: 'completed',
                    score: businessRisk.score,
                    level: businessRisk.level
                },
                { step: 7, name: 'generate-executive-report', status: 'completed' },
                { step: 8, name: 'generate-technical-report', status: 'completed' },
                {
                    step: 9,
                    name: 'remediation-plan',
                    status: 'completed',
                    plans: remediationPlans.length,
                    primaryFindingId: primaryFindingId ?? null
                }
            ],
            discovery,
            validatedPaths,
            chain,
            attackGraph,
            mitreMapping,
            businessRisk,
            executiveReport,
            technicalReport,
            primaryRemediation,
            remediationPlans
        };
    }
};
__decorate([
    Tool({
        name: 'run-red-team-assessment',
        description: 'Orchestrate a full authorized Active Directory red-team assessment workflow: discover assets, validate attack paths, correlate findings into an attack graph, map MITRE ATT&CK techniques, calculate business risk, and generate executive/technical reports plus remediation plans. Reuses discover-assets, validate-path, chain-findings, and remediation-plan — does not reimplement them.',
        inputSchema: z.object({
            assessmentId: z
                .string()
                .describe('Authorized assessment id, e.g. "ASMT-2026-0714"'),
            scope: z
                .string()
                .optional()
                .describe('AD domain scope, e.g. "CORP.LOCAL". Defaults to the assessment scope when omitted.'),
            type: z
                .enum(['domain-controller', 'certificate-authority', 'member-server', 'workstation'])
                .optional()
                .describe('Optional asset-type filter for discovery'),
            primaryFindingId: z
                .string()
                .optional()
                .describe('Primary finding for the detailed remediation plan (defaults to highest-severity finding with a plan)')
        })
    }),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [Object, Object]),
    __metadata("design:returntype", Promise)
], OrchestrateTools.prototype, "runRedTeamAssessment", null);
OrchestrateTools = __decorate([
    Injectable({ deps: [AssessTools, ReportTools, AdStrikeDataService] }),
    __metadata("design:paramtypes", [AssessTools,
        ReportTools,
        AdStrikeDataService])
], OrchestrateTools);
export { OrchestrateTools };
//# sourceMappingURL=orchestrate.tools.js.map