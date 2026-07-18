var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
var __metadata = (this && this.__metadata) || function (k, v) {
    if (typeof Reflect === "object" && typeof Reflect.metadata === "function") return Reflect.metadata(k, v);
};
import { ToolDecorator as Tool, Widget, Injectable, z } from '@nitrostack/core';
import { AdStrikeDataService } from './adstrike-data.service.js';
import { LdapService } from '../ldap/ldap.service.js';
import { AssessmentEngineService } from './assessment-engine.service.js';
let AssessTools = class AssessTools {
    dataService;
    ldapService;
    assessmentEngine;
    constructor(dataService, ldapService, assessmentEngine) {
        this.dataService = dataService;
        this.ldapService = ldapService;
        this.assessmentEngine = assessmentEngine;
    }
    async discoverAssets(input, ctx) {
        ctx.logger.info('Discovering AD assets', input);
        const assets = this.dataService.findAssetsByScope(input.scope, input.type, input.assessmentId);
        return {
            scope: input.scope ?? 'all',
            type: input.type ?? 'all',
            assessmentId: input.assessmentId ?? null,
            count: assets.length,
            assets
        };
    }
    async validatePath(input, ctx) {
        ctx.logger.info('Validating attack path', input);
        // If an assessmentId is provided, verify the assetId belongs to that assessment
        if (input.assessmentId) {
            const assessmentAssets = this.dataService.findAssetsByScope(undefined, undefined, input.assessmentId);
            const knownIds = assessmentAssets.map((a) => a.id);
            if (!knownIds.includes(input.assetId)) {
                return {
                    assetId: input.assetId,
                    assessmentId: input.assessmentId,
                    exploitable: false,
                    message: `Asset "${input.assetId}" was not found in assessment ${input.assessmentId}. Known asset IDs: ${knownIds.join(', ') || 'none'}`
                };
            }
        }
        const asset = this.dataService.getAsset(input.assetId);
        const path = this.dataService.getAttackPath(input.assetId);
        if (!path) {
            return {
                assetId: input.assetId,
                exploitable: false,
                message: asset
                    ? `No exploitable attack path validated for ${asset.hostname}.`
                    : `Asset ${input.assetId} was not found in scope.`
            };
        }
        return {
            assetId: input.assetId,
            hostname: asset?.hostname ?? input.assetId,
            exploitable: path.exploitable,
            confidence: path.confidence,
            title: path.title,
            summary: path.summary,
            steps: path.steps,
            mitreTags: path.mitreTags,
            findingIds: path.findingIds,
            impact: path.impact
        };
    }
    async runLdapAssessment(input, ctx) {
        ctx.logger.info('Starting live LDAP Active Directory security assessment', input);
        try {
            // Run the full assessment through the engine — this populates the data store
            // with live LDAP data and registers all findings under the given assessmentId
            await this.assessmentEngine.runAssessment({
                assessmentId: input.assessmentId
            });
            // Load assets and findings from the assessment that was just populated
            const assets = this.dataService.findAssetsByScope(undefined, undefined, input.assessmentId);
            const findings = this.dataService.getFindings(input.assessmentId);
            // Compute risk score from real findings
            const severityWeight = {
                critical: 30,
                high: 20,
                medium: 10,
                low: 5,
                info: 0
            };
            let riskScore = 0;
            for (const f of findings) {
                riskScore += severityWeight[f.severity?.toLowerCase()] ?? 0;
            }
            riskScore = Math.min(100, riskScore);
            const assessment = this.dataService.getAssessment(input.assessmentId);
            return {
                assessmentId: input.assessmentId,
                scope: assessment?.scope ?? 'unknown',
                summary: {
                    totalAssets: assets.length,
                    totalFindings: findings.length,
                    criticalFindings: findings.filter((f) => f.severity === 'critical').length,
                    highFindings: findings.filter((f) => f.severity === 'high').length,
                    mediumFindings: findings.filter((f) => f.severity === 'medium').length,
                    lowFindings: findings.filter((f) => f.severity === 'low').length,
                    riskScore
                },
                assets: assets.map((a) => ({
                    id: a.id,
                    hostname: a.hostname,
                    type: a.type,
                    riskLevel: a.riskLevel,
                    riskScore: a.riskScore
                })),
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
                    remediation: f.remediation
                }))
            };
        }
        catch (error) {
            throw new Error(`LDAP AD Assessment failed: ${error.message || error}`);
        }
    }
};
__decorate([
    Tool({
        name: 'discover-assets',
        description: 'ALWAYS call this tool when the user asks to discover, list, scan, or enumerate Active Directory assets, domain controllers, CAs, servers, or workstations — even if a similar scan was run earlier. Never answer from memory. Filter by domain scope (e.g. CORP.LOCAL), asset type (domain-controller), and assessment id (e.g. ASMT-2026-0714 or ASMT-2026). Returns assets and renders the asset-list widget.',
        inputSchema: z.object({
            scope: z.string().optional().describe('AD domain scope to filter by, e.g. "CORP.LOCAL"'),
            type: z
                .enum(['domain-controller', 'certificate-authority', 'member-server', 'workstation'])
                .optional()
                .describe('Filter to a specific asset type, e.g. domain-controller'),
            assessmentId: z
                .string()
                .optional()
                .describe('Assessment id to scope discovery, e.g. "ASMT-2026-0714" or prefix "ASMT-2026"')
        })
    }),
    Widget({ route: 'asset-list' }),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [Object, Object]),
    __metadata("design:returntype", Promise)
], AssessTools.prototype, "discoverAssets", null);
__decorate([
    Tool({
        name: 'validate-path',
        description: 'Validate the exploitable attack path for a discovered Active Directory asset. Resolves the assetId from the current assessment\'s discovered assets — never uses hardcoded IDs. Returns the attack chain steps mapped to MITRE ATT&CK techniques, confidence, and impact.',
        inputSchema: z.object({
            assetId: z.string().describe('The asset id to validate — must be an id from a previously discovered assessment asset'),
            assessmentId: z.string().optional().describe('Assessment id to scope the lookup, e.g. "ASMT-2026-0714"')
        })
    }),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [Object, Object]),
    __metadata("design:returntype", Promise)
], AssessTools.prototype, "validatePath", null);
__decorate([
    Tool({
        name: 'run-ldap-assessment',
        description: 'Perform a live Active Directory security assessment by querying AD Users, Groups, and Computers via LDAP and computing risk metrics. Loads all IDs and findings from the assessment — never uses hardcoded asset or finding IDs.',
        inputSchema: z.object({
            assessmentId: z
                .string()
                .describe('Authorized assessment id, e.g. "ASMT-2026-0714"')
        })
    }),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [Object, Object]),
    __metadata("design:returntype", Promise)
], AssessTools.prototype, "runLdapAssessment", null);
AssessTools = __decorate([
    Injectable({ deps: [AdStrikeDataService, LdapService, AssessmentEngineService] }),
    __metadata("design:paramtypes", [AdStrikeDataService,
        LdapService,
        AssessmentEngineService])
], AssessTools);
export { AssessTools };
//# sourceMappingURL=assess.tools.js.map