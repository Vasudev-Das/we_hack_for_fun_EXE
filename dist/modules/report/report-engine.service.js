/**
 * ReportEngineService — ADStrike
 *
 * Compiles the outputs of the Assessment Engine, Attack Graph Engine,
 * MITRE ATT&CK Mapper, and Remediation Engine into a single, unified,
 * structured JSON report.
 */
var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
var __metadata = (this && this.__metadata) || function (k, v) {
    if (typeof Reflect === "object" && typeof Reflect.metadata === "function") return Reflect.metadata(k, v);
};
import { Injectable } from '@nitrostack/core';
import { AdStrikeDataService } from '../assess/adstrike-data.service.js';
import { AssessmentEngineService } from '../assess/assessment-engine.service.js';
import { GraphBuilderService } from '../attack-graph/graph-builder.service.js';
import { MitreMapperService } from '../mitre/mitre-mapper.service.js';
import { RemediationEngineService } from '../remediation/remediation-engine.service.js';
// =============================================================================
// Scoring weights (consistent with OrchestrateTools)
// =============================================================================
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
// =============================================================================
// Service
// =============================================================================
let ReportEngineService = class ReportEngineService {
    dataService;
    assessmentEngine;
    graphBuilder;
    mitreMapper;
    remediationEngine;
    constructor(dataService, assessmentEngine, graphBuilder, mitreMapper, remediationEngine) {
        this.dataService = dataService;
        this.assessmentEngine = assessmentEngine;
        this.graphBuilder = graphBuilder;
        this.mitreMapper = mitreMapper;
        this.remediationEngine = remediationEngine;
    }
    /**
     * Orchestrates the complete generation of a structured JSON report.
     *
     * @param request - Parameters including assessment ID and filters.
     * @returns Structured JSON report.
     */
    async generateReport(request) {
        const generatedAt = new Date().toISOString();
        // 1. Get assessment metadata
        const assessment = this.dataService.getAssessment(request.assessmentId);
        const scope = request.scope ?? assessment?.scope ?? 'CORP.LOCAL';
        // 2. Run assessment (Risk Engine / Assessment Engine)
        const assessmentRunResult = await this.assessmentEngine.runAssessment({
            assessmentId: request.assessmentId,
            scope,
            type: request.type
        });
        const { assets, validatedPaths, summary } = assessmentRunResult;
        const findings = this.dataService.getFindings(request.assessmentId);
        // 3. Build attack graph
        const graphBuildResult = await this.graphBuilder.buildEnrichedGraph({
            assessmentId: request.assessmentId,
            scope
        });
        // 4. Enrich MITRE techniques
        const mitreMapResult = this.mitreMapper.fromAssessmentResult(assessmentRunResult);
        // 5. Generate prioritized remediations
        const remediationResult = await this.remediationEngine.generateRecommendations({
            assessmentId: request.assessmentId,
            mitreMapResult,
            minimumPriority: request.minimumRemediationPriority
        });
        // 6. Fetch escalation chain
        const chain = this.dataService.getChain(request.assessmentId) ?? null;
        // 7. Calculate Business Risk metrics (consistent with OrchestrateTools logic)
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
        const maxAssetRisk = assets.reduce((m, a) => Math.max(m, a.riskScore ?? 0), 0);
        const normalized = weightTotal > 0 ? Math.min(100, Math.round((weightedSum / weightTotal) * 100)) : 0;
        const businessRiskScore = Math.max(normalized, maxAssetRisk);
        const businessRiskLevel = this.deriveRiskLevel(businessRiskScore);
        // 8. Compose ReportExecutiveSummary
        const extractCount = (desc, defaultVal) => {
            if (!desc)
                return defaultVal;
            const match = desc.match(/(\d+)\s+(user|group|computer)/i) || desc.match(/total of (\d+)/i) || desc.match(/Discovered (\d+)/i);
            return match ? parseInt(match[1], 10) : defaultVal;
        };
        const userFinding = findings.find((f) => f.id === 'FND-LDAP-USERS' || f.title.includes('Users'));
        const groupFinding = findings.find((f) => f.id === 'FND-LDAP-GROUPS' || f.title.includes('Groups'));
        const compFinding = findings.find((f) => f.id === 'FND-LDAP-COMPUTERS' || f.title.includes('Computers'));
        const usersCount = extractCount(userFinding?.description, assets.filter((a) => a.type === 'user').length);
        const groupsCount = extractCount(groupFinding?.description, assets.filter((a) => a.type === 'group').length);
        const dcsCount = assets.filter((a) => a.type === 'domain-controller').length;
        const computersCount = extractCount(compFinding?.description, assets.filter((a) => ['computer', 'member-server', 'workstation', 'domain-controller'].includes(a.type)).length);
        const totalAssets = usersCount > 0 ? (usersCount + groupsCount + computersCount) : assets.length;
        const executiveSummary = {
            title: assessment?.name ?? `Red Team Assessment Report for ${scope}`,
            assessmentId: request.assessmentId,
            scope,
            authorizedBy: assessment?.authorizedBy ?? 'unknown',
            status: assessment?.status ?? 'unknown',
            startedAt: assessment?.startedAt ? new Date(assessment.startedAt).toISOString() : null,
            completedAt: generatedAt,
            headline: `Overall business risk: ${businessRiskLevel.toUpperCase()} (${businessRiskScore}/100)`,
            keyMetrics: {
                assetsDiscovered: assets.length,
                exploitablePaths: validatedPaths.filter((p) => p.exploitable).length,
                findingsCount: findings.length,
                criticalFindings: findings.filter((f) => f.severity === 'critical').length,
                highFindings: findings.filter((f) => f.severity === 'high').length,
                mitreTechniquesCount: mitreMapResult.techniqueCount,
                escalationChainLength: chain?.nodes.length ?? 0,
                chainRisk: chain?.overallRisk ?? 'n/a'
            },
            topRisks: findings
                .slice()
                .sort((a, b) => (b.cvss ?? 0) - (a.cvss ?? 0))
                .slice(0, 5)
                .map((f) => ({
                id: f.id,
                title: f.title,
                severity: f.severity,
                cvss: f.cvss ?? 0,
                assetId: f.assetId,
                hostname: this.dataService.getAsset(f.assetId)?.hostname ?? f.assetId
            })),
            attackNarrative: chain?.summary ?? 'No end-to-end privilege-escalation chain was correlated for this assessment.',
            remediationOutlook: remediationResult.recommendations.length > 0
                ? 'Applying P0 remediations is projected to break the primary escalation chain and materially reduce domain-compromise risk.'
                : 'Remediation catalog incomplete for this assessment — manual prioritization required.',
            "Users": usersCount,
            "Groups": groupsCount,
            "Computers": computersCount,
            "Domain Controllers": dcsCount,
            "Total Assets": totalAssets,
            "Critical Findings": findings.filter((f) => f.severity === 'critical').length,
            "High Findings": findings.filter((f) => f.severity === 'high').length,
            "Medium Findings": findings.filter((f) => f.severity === 'medium').length,
            "Risk Score": businessRiskScore,
            "Validated Attack Paths": validatedPaths.length,
            "MITRE ATT&CK Summary": `${mitreMapResult.techniqueCount} techniques mapped across ${mitreMapResult.tacticCoverage.length} tactics.`,
            "Top Recommendations": remediationResult.recommendations.slice(0, 5)
        };
        // 9. Compose Risk Summary
        const riskSummary = {
            score: businessRiskScore,
            level: businessRiskLevel,
            narrative: chain?.summary
                ? `Business risk is ${businessRiskLevel} (${businessRiskScore}/100). ${chain.summary}`
                : `Business risk is ${businessRiskLevel} (${businessRiskScore}/100) based on ${findings.length} findings across ${assets.length} assets.`,
            findingDistribution: {
                critical: findings.filter((f) => f.severity === 'critical').length,
                high: findings.filter((f) => f.severity === 'high').length,
                medium: findings.filter((f) => f.severity === 'medium').length,
                low: findings.filter((f) => f.severity === 'low').length,
                info: findings.filter((f) => f.severity === 'info').length
            },
            assetCount: assets.length,
            assets: assets.map((a) => ({
                id: a.id,
                hostname: a.hostname,
                type: a.type,
                riskLevel: a.riskLevel,
                riskScore: a.riskScore,
                findingCount: a.findingCount
            }))
        };
        // 10. Technical Findings
        const technicalFindings = findings.map((f) => ({
            ...f,
            hostname: this.dataService.getAsset(f.assetId)?.hostname ?? f.assetId
        }));
        // 11. MITRE Mapping
        const mitreMapping = {
            techniqueCount: mitreMapResult.techniqueCount,
            resolvedCount: mitreMapResult.resolvedCount,
            tacticCoverage: mitreMapResult.tacticCoverage,
            techniques: mitreMapResult.techniques
        };
        // 12. Attack Paths
        const attackPaths = {
            validatedPathCount: validatedPaths.length,
            exploitablePathCount: validatedPaths.filter((p) => p.exploitable).length,
            validatedPaths,
            correlatedChain: chain,
            attackGraph: graphBuildResult.graph
        };
        // 13. Remediation Plan
        const remediationPlan = {
            totalFindingsWithRemediation: remediationResult.totalFindingsWithRemediation,
            p0Count: remediationResult.p0Count,
            p1Count: remediationResult.p1Count,
            p2Count: remediationResult.p2Count,
            p3Count: remediationResult.p3Count,
            executiveSummary: remediationResult.executiveSummary,
            recommendations: remediationResult.recommendations
        };
        return {
            assessmentId: request.assessmentId,
            scope,
            generatedAt,
            executiveSummary,
            riskSummary,
            technicalFindings,
            mitreMapping,
            attackPaths,
            remediationPlan
        };
    }
    // ===========================================================================
    // Helpers
    // ===========================================================================
    deriveRiskLevel(score) {
        if (score >= 90)
            return 'critical';
        if (score >= 70)
            return 'high';
        if (score >= 40)
            return 'medium';
        return 'low';
    }
};
ReportEngineService = __decorate([
    Injectable({
        deps: [
            AdStrikeDataService,
            AssessmentEngineService,
            GraphBuilderService,
            MitreMapperService,
            RemediationEngineService
        ]
    }),
    __metadata("design:paramtypes", [AdStrikeDataService,
        AssessmentEngineService,
        GraphBuilderService,
        MitreMapperService,
        RemediationEngineService])
], ReportEngineService);
export { ReportEngineService };
//# sourceMappingURL=report-engine.service.js.map