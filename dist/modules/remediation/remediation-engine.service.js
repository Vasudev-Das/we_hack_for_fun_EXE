/**
 * RemediationEngineService — ADStrike
 *
 * Consumes Risk Engine output (AdStrikeDataService findings, attack paths,
 * chain, SimulatedImpact) and MITRE mapper output (MitreMapperService) to
 * produce prioritized, narrated remediation recommendations.
 *
 * What this service does that the existing remediation-plan tool does NOT:
 *   - Computes a numeric priority score (0–100) from CVSS, severity, chain
 *     position, exploit confidence, and asset criticality.
 *   - Assigns P0–P3 priority tiers with written rationale.
 *   - Generates business impact narratives (non-technical audience).
 *   - Generates security impact narratives (technical audience, MITRE-linked).
 *   - Enriches effort data: calendar estimate, rationale, primary owner.
 *   - Produces concrete, testable validation steps per finding.
 *   - Integrates MITRE detection/mitigation context inline.
 *   - Returns a sorted RemediationResult ready for direct tool/widget output.
 *
 * Design principles:
 *   - Stateless: no mutable instance state; every call is self-contained.
 *   - No PDF / rendering: returns plain serializable data only.
 *   - Reuses, never duplicates: data access via AdStrikeDataService;
 *     MITRE enrichment via MitreMapperService.
 *   - The existing remediation-plan MCP tool is untouched.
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
import { MitreMapperService } from '../mitre/mitre-mapper.service.js';
// =============================================================================
// Scoring weights
// =============================================================================
/** CVSS ranges → additive score contribution (0–35). */
const CVSS_SCORE = [
    { min: 9.0, score: 35 },
    { min: 7.0, score: 25 },
    { min: 5.0, score: 15 },
    { min: 0.0, score: 5 }
];
/** Finding severity → additive score (0–25). */
const SEVERITY_SCORE = {
    critical: 25,
    high: 18,
    medium: 10,
    low: 4,
    info: 0
};
/** Asset risk level → additive score (0–15). */
const ASSET_RISK_SCORE = {
    critical: 15,
    high: 10,
    medium: 5,
    low: 2
};
/** Exploit confidence → additive score (0–15). */
const CONFIDENCE_SCORE = {
    high: 15,
    medium: 8,
    low: 3
};
/** Chain position bonus: finding is on the chain → +10. */
const CHAIN_BONUS = 10;
// =============================================================================
// Priority tier thresholds (priorityScore → P-tier)
// =============================================================================
const PRIORITY_THRESHOLDS = [
    { min: 75, tier: 'P0' },
    { min: 55, tier: 'P1' },
    { min: 30, tier: 'P2' },
    { min: 0, tier: 'P3' }
];
// =============================================================================
// Effort tier enrichment
// =============================================================================
const EFFORT_ENRICHMENT = {
    low: {
        tier: 'low',
        estimate: '24–48 hours',
        rationale: 'Configuration change with no service interruption; reversible if needed.'
    },
    medium: {
        tier: 'medium',
        estimate: '3–5 business days',
        rationale: 'Requires testing in staging environment and a scheduled maintenance window.'
    },
    high: {
        tier: 'high',
        estimate: '2–4 weeks',
        rationale: 'Involves architecture changes, cross-team coordination, or significant regression risk.'
    },
    'very-high': {
        tier: 'very-high',
        estimate: '4–12 weeks',
        rationale: 'Requires vendor engagement, large-scale rollout, or domain-wide group policy changes.'
    }
};
// =============================================================================
// Service
// =============================================================================
let RemediationEngineService = class RemediationEngineService {
    dataService;
    mitreMapper;
    constructor(dataService, mitreMapper) {
        this.dataService = dataService;
        this.mitreMapper = mitreMapper;
    }
    // ===========================================================================
    // Public API
    // ===========================================================================
    /**
     * Generate prioritized remediation recommendations for an assessment.
     *
     * Phase 1 — Collect: gather findings, remediations, chain, and asset data.
     * Phase 2 — Score: compute a 0–100 priority score per finding using CVSS,
     *             severity, chain position, exploit confidence, and asset risk.
     * Phase 3 — Enrich: generate business impact, security impact, effort, and
     *             validation steps for each recommendation.
     * Phase 4 — MITRE: attach enriched technique records for inline context.
     * Phase 5 — Sort and filter: apply priority tier filter; sort P0→P3,
     *             then by priorityScore descending within each tier.
     * Phase 6 — Summarize: compute executive summary narrative.
     *
     * @param request - Scoped remediation request.
     * @returns Sorted, narrated RemediationResult.
     */
    async generateRecommendations(request) {
        const generatedAt = new Date().toISOString();
        // -------------------------------------------------------------------------
        // Phase 1: Collect data surfaces
        // -------------------------------------------------------------------------
        const findings = this.dataService.getFindings(request.assessmentId);
        const chain = this.dataService.getChain(request.assessmentId);
        const assessment = this.dataService.getAssessment(request.assessmentId);
        // Build a set of finding ids that appear on the escalation chain
        const chainFindingIds = new Set((chain?.nodes ?? [])
            .map((n) => n.finding)
            .filter((f) => f?.startsWith('FND-')));
        // Build the MITRE map (use pre-computed result when caller provides it)
        const allMitreTags = [
            ...new Set(findings.flatMap((f) => f.mitreTags ?? []))
        ];
        const mitreMapResult = request.mitreMapResult ??
            this.mitreMapper.mapTechniques({ techniqueIds: allMitreTags });
        const mitreByTag = new Map(mitreMapResult.techniques.map((t) => [t.techniqueId, t]));
        // -------------------------------------------------------------------------
        // Phase 2–4: Score and enrich per finding
        // -------------------------------------------------------------------------
        const remediationIds = this.dataService.getRemediationIdsForAssessment(request.assessmentId);
        const remediationIdSet = new Set(remediationIds);
        const recommendations = [];
        for (const finding of findings) {
            // Only process findings that have a registered remediation
            if (!remediationIdSet.has(finding.id))
                continue;
            const remediation = this.dataService.getRemediation(finding.id);
            if (!remediation)
                continue;
            const asset = this.dataService.getAsset(finding.assetId);
            const attackPath = this.dataService.getAttackPath(finding.assetId);
            const isOnChain = chainFindingIds.has(finding.id);
            const confidence = attackPath?.confidence ?? 'low';
            const priorityScore = this.computePriorityScore(finding, asset, isOnChain, confidence);
            const priority = this.scoreToPriority(priorityScore, remediation, isOnChain);
            // Gather MITRE technique records for this finding's tags
            const findingTechniques = (finding.mitreTags ?? [])
                .map((tag) => mitreByTag.get(tag.toUpperCase()))
                .filter((t) => Boolean(t));
            const recommendation = {
                findingId: finding.id,
                findingTitle: finding.title,
                assetId: finding.assetId,
                cvssScore: finding.cvss ?? 0,
                severity: finding.severity,
                priority,
                priorityScore,
                priorityRationale: this.buildPriorityRationale(priority, finding, asset, isOnChain, chain?.nodes.find((n) => n.finding === finding.id)?.step, remediation.simulatedImpact?.chainBroken ?? false),
                businessImpact: this.buildBusinessImpact(finding, asset, remediation, assessment?.scope),
                securityImpact: this.buildSecurityImpact(finding, attackPath, findingTechniques),
                fixes: remediation.fixes.map((fix, idx) => ({
                    order: fix.order,
                    action: fix.action,
                    owner: fix.owner,
                    eta: fix.eta,
                    blocking: idx === 0 // first fix is always blocking; rest can be parallel
                })),
                effort: this.buildEffort(remediation, asset),
                validationSteps: this.buildValidationSteps(finding, remediation, findingTechniques, asset),
                mitreTechniques: findingTechniques,
                riskScoreDelta: (remediation.simulatedImpact?.riskScoreBefore ?? 0) -
                    (remediation.simulatedImpact?.riskScoreAfter ?? 0),
                residualRiskScore: remediation.simulatedImpact?.riskScoreAfter ?? 0,
                chainBreaking: remediation.simulatedImpact?.chainBroken ?? false,
                chainBreakStep: remediation.simulatedImpact?.chainBroken
                    ? remediation.simulatedImpact.brokenAtStep
                    : undefined
            };
            recommendations.push(recommendation);
        }
        // -------------------------------------------------------------------------
        // Phase 5: Filter by minimumPriority and sort
        // -------------------------------------------------------------------------
        const PRIORITY_ORDER = { P0: 0, P1: 1, P2: 2, P3: 3 };
        const minTier = request.minimumPriority ?? 'P3';
        const filtered = recommendations
            .filter((r) => PRIORITY_ORDER[r.priority] <= PRIORITY_ORDER[minTier])
            .sort((a, b) => {
            const tierDiff = PRIORITY_ORDER[a.priority] - PRIORITY_ORDER[b.priority];
            if (tierDiff !== 0)
                return tierDiff;
            return b.priorityScore - a.priorityScore;
        });
        const limited = request.limit != null ? filtered.slice(0, request.limit) : filtered;
        // -------------------------------------------------------------------------
        // Phase 6: Count tiers and build executive summary
        // -------------------------------------------------------------------------
        const p0 = limited.filter((r) => r.priority === 'P0');
        const p1 = limited.filter((r) => r.priority === 'P1');
        const p2 = limited.filter((r) => r.priority === 'P2');
        const p3 = limited.filter((r) => r.priority === 'P3');
        return {
            assessmentId: request.assessmentId,
            generatedAt,
            totalFindingsWithRemediation: remediationIds.length,
            p0Count: p0.length,
            p1Count: p1.length,
            p2Count: p2.length,
            p3Count: p3.length,
            recommendations: limited,
            executiveSummary: this.buildExecutiveSummary(limited, request.assessmentId, assessment?.scope)
        };
    }
    // ===========================================================================
    // Priority scoring
    // ===========================================================================
    /**
     * Compute a 0–100 priority score by summing weighted signals.
     *
     * Components:
     *   CVSS (0–35) + Severity (0–25) + Asset risk (0–15) +
     *   Exploit confidence (0–15) + Chain bonus (0–10) = max 100.
     */
    computePriorityScore(finding, asset, isOnChain, confidence) {
        const cvss = finding.cvss ?? 0;
        const cvssContrib = CVSS_SCORE.find((c) => cvss >= c.min)?.score ?? 0;
        const severityContrib = SEVERITY_SCORE[finding.severity?.toLowerCase()] ?? 0;
        const assetContrib = ASSET_RISK_SCORE[asset?.riskLevel?.toLowerCase() ?? ''] ?? 0;
        const confidenceContrib = CONFIDENCE_SCORE[confidence?.toLowerCase()] ?? 0;
        const chainContrib = isOnChain ? CHAIN_BONUS : 0;
        return Math.min(100, cvssContrib + severityContrib + assetContrib + confidenceContrib + chainContrib);
    }
    /**
     * Map a numeric priority score to a P-tier.
     * Override to P0 when the remediation is chain-breaking regardless of score,
     * to ensure chain-breaking fixes are never downgraded.
     */
    scoreToPriority(score, remediation, isOnChain) {
        // Chain-breaking + on-chain = always P0
        if (isOnChain && remediation.simulatedImpact?.chainBroken)
            return 'P0';
        // Score-based tier
        return (PRIORITY_THRESHOLDS.find((t) => score >= t.min)?.tier ?? 'P3');
    }
    // ===========================================================================
    // Narrative builders
    // ===========================================================================
    buildPriorityRationale(priority, finding, asset, isOnChain, chainStep, chainBreaking) {
        const parts = [`${priority}:`];
        if (isOnChain && chainBreaking) {
            parts.push(`This finding is step ${chainStep ?? '?'} of the active privilege-escalation chain.`, 'Remediating it breaks the chain and prevents full domain compromise.');
        }
        else if (isOnChain) {
            parts.push(`Finding is part of the escalation chain (step ${chainStep ?? '?'}) but does not break it alone.`);
        }
        parts.push(`CVSS ${finding.cvss ?? 'N/A'} (${finding.severity})`, `on ${asset?.hostname ?? finding.assetId}`, `(asset risk: ${asset?.riskLevel ?? 'unknown'}).`);
        return parts.join(' ');
    }
    /**
     * Business impact — what happens to the organization if this finding is
     * NOT fixed. Non-technical language, operational consequences.
     */
    buildBusinessImpact(finding, asset, remediation, scope) {
        const domain = scope ?? asset?.domain ?? 'the domain';
        const hostname = asset?.hostname ?? finding.assetId;
        const riskLevel = asset?.riskLevel ?? 'high';
        const si = remediation.simulatedImpact;
        const sentences = [];
        // Lead: what the asset is and what compromise means
        if (asset?.type === 'domain-controller') {
            sentences.push(`${hostname} is a Domain Controller for ${domain}. Compromise of this system grants an attacker full administrative control over every user account, computer, and service in the domain.`);
        }
        else if (asset?.type === 'certificate-authority') {
            sentences.push(`${hostname} hosts Active Directory Certificate Services. Misuse of this system enables an attacker to issue fraudulent certificates accepted by every domain-joined system, bypassing authentication and encryption controls enterprise-wide.`);
        }
        else {
            sentences.push(`${hostname} (${asset?.type ?? 'server'}) is exposed to a ${riskLevel}-risk vulnerability that could be used as a pivot point within ${domain}.`);
        }
        // Simulated impact
        if (si) {
            sentences.push(`If unmitigated, this finding contributes a risk score of ${si.riskScoreBefore}/100 to ${hostname}.`, `Applying this remediation is projected to reduce that score to ${si.riskScoreAfter}/100 — a reduction of ${si.riskScoreBefore - si.riskScoreAfter} points.`);
            if (si.chainBroken) {
                sentences.push(`This fix breaks the active escalation chain at step ${si.brokenAtStep}, preventing an attacker from achieving ${si.residualRisk === 'low' ? 'domain dominance' : 'further privilege escalation'}.`);
            }
        }
        // Regulatory / operational consequence
        if (riskLevel === 'critical' || finding.severity === 'critical') {
            sentences.push(`An unmitigated domain compromise would trigger regulatory notification obligations (GDPR, SOX, PCI-DSS) and could result in prolonged service outages, reputational damage, and significant remediation costs.`);
        }
        return sentences.join(' ');
    }
    /**
     * Security impact — what attack capabilities are unlocked by this finding.
     * Technical language, MITRE technique references.
     */
    buildSecurityImpact(finding, attackPath, techniques) {
        const sentences = [];
        // Direct finding description
        sentences.push(finding.description);
        // Attack path impact
        if (attackPath?.impact) {
            sentences.push(attackPath.impact);
        }
        // MITRE technique names
        if (techniques.length > 0) {
            const techniqueList = techniques
                .map((t) => `${t.techniqueId} (${t.techniqueName})`)
                .join(', ');
            sentences.push(`This finding enables the following ATT&CK techniques: ${techniqueList}.`);
            // Pull one detection sentence from the first technique as a teaser
            const firstDetection = techniques[0]?.detectionOpportunities?.[0];
            if (firstDetection) {
                sentences.push(`Key detection opportunity: ${firstDetection}`);
            }
        }
        return sentences.join(' ');
    }
    // ===========================================================================
    // Effort enrichment
    // ===========================================================================
    buildEffort(remediation, asset) {
        const raw = remediation.effort?.toLowerCase() ?? 'medium';
        const enriched = EFFORT_ENRICHMENT[raw] ?? EFFORT_ENRICHMENT['medium'];
        // Determine primary owner from first fix, fall back to asset-type heuristic
        const primaryOwner = remediation.fixes?.[0]?.owner ??
            this.inferOwnerFromAsset(asset);
        return {
            tier: enriched.tier,
            estimate: enriched.estimate,
            rationale: enriched.rationale,
            primaryOwner
        };
    }
    inferOwnerFromAsset(asset) {
        switch (asset?.type) {
            case 'domain-controller':
                return 'AD Platform Team';
            case 'certificate-authority':
                return 'PKI Team';
            case 'member-server':
                return 'Server Operations';
            case 'workstation':
                return 'Endpoint Engineering';
            default:
                return 'Security Operations';
        }
    }
    // ===========================================================================
    // Validation steps
    // ===========================================================================
    /**
     * Generate concrete, testable validation steps for a finding.
     *
     * Strategy:
     *   1. Emit one validation step derived from each fix action.
     *   2. Append one MITRE-driven detection validation step per linked
     *      technique (capped at 2 techniques to keep steps actionable).
     *   3. Always include a "re-run assessment" step as final confirmation.
     */
    buildValidationSteps(finding, remediation, techniques, asset) {
        const steps = [];
        let order = 1;
        // Steps derived from fix actions
        for (const fix of remediation.fixes) {
            const step = this.validationStepFromFix(fix.action, fix.order, asset, order);
            if (step) {
                steps.push(step);
                order++;
            }
        }
        // MITRE-driven detection validation steps (max 2 techniques)
        for (const technique of techniques.slice(0, 2)) {
            const detectionHint = technique.detectionOpportunities?.[0];
            if (!detectionHint)
                continue;
            steps.push({
                order: order++,
                action: `Validate detection: ${detectionHint}`,
                expectedOutcome: `No alert triggered; or alert triggered only when deliberately re-running the attack simulation against a test account — not for legitimate operations.`,
                tool: this.inferDetectionTool(technique.techniqueId)
            });
        }
        // Always-present final confirmation step
        steps.push({
            order: order++,
            action: `Re-run the attack path validation for asset ${finding.assetId} using the validate-path tool (or equivalent: Certipy/Rubeus/BloodHound path query).`,
            expectedOutcome: `Attack path for ${finding.assetId} returns exploitable: false or path not found, confirming the remediation broke the attack vector.`,
            tool: 'ADStrike validate-path / Certipy / BloodHound'
        });
        return steps;
    }
    /**
     * Derive a concrete validation step from a single fix action sentence.
     * Uses keyword heuristics to generate a testable PowerShell or tool command.
     */
    validationStepFromFix(action, fixOrder, asset, stepOrder) {
        const lower = action.toLowerCase();
        const hostname = asset?.hostname ?? 'TARGET';
        if (lower.includes('unconstrained delegation') || lower.includes('trustedfordelegation')) {
            return {
                order: stepOrder,
                action: `Confirm delegation removal on ${hostname}:\nGet-ADComputer ${hostname.split('.')[0] ?? hostname} -Properties TrustedForDelegation | Select-Object Name, TrustedForDelegation`,
                expectedOutcome: `TrustedForDelegation = False`,
                tool: 'PowerShell (ActiveDirectory module)'
            };
        }
        if (lower.includes('krbtgt') || lower.includes('password') && lower.includes('rotate')) {
            return {
                order: stepOrder,
                action: `Verify KRBTGT password age after double rotation:\n(Get-ADUser krbtgt -Properties PasswordLastSet).PasswordLastSet`,
                expectedOutcome: `PasswordLastSet timestamp reflects the rotation performed within the last 24 hours; old Kerberos tickets older than MaxTicketAge are rejected.`,
                tool: 'PowerShell (ActiveDirectory module)'
            };
        }
        if (lower.includes('protected users') || lower.includes('sensitive')) {
            return {
                order: stepOrder,
                action: `Confirm Protected Users group membership:\nGet-ADGroupMember "Protected Users" | Where-Object { $_.SamAccountName -eq "${hostname.split('.')[0] ?? hostname}" }`,
                expectedOutcome: `Account appears in Protected Users group; Kerberos TGT lifetime reduced to 4 hours.`,
                tool: 'PowerShell (ActiveDirectory module)'
            };
        }
        if (lower.includes('san') || lower.includes('template') || lower.includes('certificate')) {
            return {
                order: stepOrder,
                action: `Audit certificate template for enrollee-supplied SAN:\ncertipy find -u <test_user>@${asset?.domain ?? 'CORP.LOCAL'} -p <pass> -stdout | grep -A5 "Vulnerable"`,
                expectedOutcome: `No templates flagged as vulnerable to ESC1 (ENROLLEE_SUPPLIES_SUBJECT removed or template disabled).`,
                tool: 'Certipy'
            };
        }
        if (lower.includes('extended protection') || lower.includes('channel binding') || lower.includes('epa')) {
            return {
                order: stepOrder,
                action: `Verify Extended Protection for Authentication on IIS:\nInvoke-WebRequest -Uri "http://${hostname}/certsrv/" -Credential (Get-Credential) -Method POST`,
                expectedOutcome: `Connection refused or 401 without channel binding — NTLM relay to certsrv is blocked.`,
                tool: 'PowerShell / curl'
            };
        }
        if (lower.includes('laps') || lower.includes('local admin')) {
            return {
                order: stepOrder,
                action: `Verify LAPS password is set and being rotated:\nGet-LapsADPassword -Identity "${hostname.split('.')[0] ?? hostname}" -AsPlainText`,
                expectedOutcome: `A LAPS-managed password is present with ExpirationTimestamp in the future.`,
                tool: 'PowerShell (LAPS module)'
            };
        }
        if (lower.includes('spn') || lower.includes('kerberoast')) {
            return {
                order: stepOrder,
                action: `Verify SPN removal and AES-only encryption:\nGet-ADUser -Filter {ServicePrincipalName -ne "$null"} -Properties ServicePrincipalName, msDS-SupportedEncryptionTypes | Where-Object { $_.msDS-SupportedEncryptionTypes -band 0x18 }`,
                expectedOutcome: `No service accounts with RC4 (0x04) encryption type and SPNs; all use AES256 (0x18).`,
                tool: 'PowerShell (ActiveDirectory module)'
            };
        }
        // Generic fallback: verify the action was applied
        return {
            order: stepOrder,
            action: `Verify fix ${fixOrder} was applied: ${action}`,
            expectedOutcome: `Configuration change is present in Active Directory / system state and verified by a second team member.`,
            tool: 'PowerShell / AD Users and Computers'
        };
    }
    /**
     * Infer the best validation tool for a MITRE technique id.
     */
    inferDetectionTool(techniqueId) {
        const t = techniqueId.toUpperCase();
        if (t === 'T1003.006' || t === 'T1003')
            return 'SIEM (Event ID 4662 / DRS replication alerts)';
        if (t === 'T1558.003' || t === 'T1558')
            return 'SIEM (Event ID 4769 / Kerberoasting detection)';
        if (t === 'T1649')
            return 'Certipy / AD CS audit log (Event ID 4886/4887)';
        if (t === 'T1187')
            return 'Network IDS / SIEM (Event ID 5145 / NTLM relay alerts)';
        if (t.startsWith('T1550'))
            return 'SIEM (Event ID 4624 LogonType 3 / NTLM pass-the-hash)';
        if (t.startsWith('T1134'))
            return 'EDR (token impersonation behavioral detection)';
        return 'SIEM / EDR';
    }
    // ===========================================================================
    // Executive summary
    // ===========================================================================
    buildExecutiveSummary(recommendations, assessmentId, scope) {
        const domain = scope ?? 'the domain';
        const p0Items = recommendations.filter((r) => r.priority === 'P0');
        const chainBreakers = recommendations.filter((r) => r.chainBreaking);
        const totalRiskReduction = recommendations.reduce((sum, r) => sum + r.riskScoreDelta, 0);
        const parts = [];
        parts.push(`Assessment ${assessmentId} (${domain}) has ${recommendations.length} remediation recommendation${recommendations.length !== 1 ? 's' : ''}.`);
        if (p0Items.length > 0) {
            const p0Titles = p0Items.map((r) => `"${r.findingTitle}"`).join(', ');
            parts.push(`${p0Items.length} P0 item${p0Items.length !== 1 ? 's' : ''} require immediate action: ${p0Titles}.`);
        }
        if (chainBreakers.length > 0) {
            parts.push(`Completing ${chainBreakers.length === 1 ? 'the P0 remediation' : `all ${chainBreakers.length} chain-breaking remediations`} will break the active privilege-escalation chain and prevent an attacker from achieving domain dominance.`);
        }
        if (totalRiskReduction > 0) {
            parts.push(`Applying all ${recommendations.length} recommendations is projected to reduce the aggregate risk score by ${totalRiskReduction} points.`);
        }
        parts.push(`Prioritize P0 items first. P1 items should be completed within one week. P2 and P3 items can follow the normal change management cadence.`);
        return parts.join(' ');
    }
};
RemediationEngineService = __decorate([
    Injectable({ deps: [AdStrikeDataService, MitreMapperService] }),
    __metadata("design:paramtypes", [AdStrikeDataService,
        MitreMapperService])
], RemediationEngineService);
export { RemediationEngineService };
//# sourceMappingURL=remediation-engine.service.js.map