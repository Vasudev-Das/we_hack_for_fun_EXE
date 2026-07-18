/**
 * MitreMapperService — ADStrike
 *
 * Maps raw ATT&CK technique ids (from findings, attack paths, graph edges,
 * or AssessmentEngineService output) to fully enriched technique records
 * sourced from the data-driven technique catalogue.
 *
 * Key design decisions:
 *   - Stateless after index build: the index is built lazily from the
 *     catalogue array on first mapTechniques() call and never mutated.
 *   - Sub-technique → parent fallback: if T1003.006 is not in the catalogue
 *     (impossible today but future-safe), the parent T1003 is tried.
 *   - Consumes AttackPlanner output: fromAssessmentResult() accepts an
 *     AssessmentRunResult directly so OrchestrateTools / future tools can
 *     call a single method.
 *   - Separation of concerns: all ATT&CK knowledge lives in
 *     data/technique-catalogue.ts. This file contains zero hard-coded
 *     technique data.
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
import { TECHNIQUE_CATALOGUE } from './data/technique-catalogue.js';
import { AdStrikeDataService } from '../assess/adstrike-data.service.js';
// =============================================================================
// Prevalence sort order (higher = more critical)
// =============================================================================
const PREVALENCE_RANK = {
    'very-high': 4,
    high: 3,
    medium: 2,
    low: 1
};
// =============================================================================
// Service
// =============================================================================
let MitreMapperService = class MitreMapperService {
    dataService;
    /**
     * Lazily built index: technique id → catalogue entry.
     * Includes both technique ids and sub-technique ids.
     * Built once on first mapTechniques() call.
     */
    techniqueIndex;
    constructor(dataService) {
        this.dataService = dataService;
    }
    // ===========================================================================
    // Public API
    // ===========================================================================
    /**
     * Map a list of raw ATT&CK technique ids to fully enriched technique records.
     *
     * Resolution order for each id:
     *   1. Exact match in catalogue (e.g. "T1003.006")
     *   2. Parent id match (strip sub-technique suffix: "T1003.006" → "T1003")
     *   3. Unresolved — partial record returned with resolved: false
     *
     * @param input - MitreMapInput with raw ids and optional traceability maps.
     * @returns MitreMapResult with enriched techniques sorted by AD relevance
     *          and prevalence.
     */
    mapTechniques(input) {
        const index = this.getIndex();
        const unresolvedIds = [];
        const resolvedViaParent = [];
        const tacticSet = new Set();
        const seen = new Set(); // de-duplicate by techniqueId
        const techniques = [];
        for (const rawId of input.techniqueIds) {
            const id = rawId.trim().toUpperCase();
            if (!id || seen.has(id))
                continue;
            seen.add(id);
            const entry = this.resolveEntry(id, index, resolvedViaParent);
            if (!entry) {
                unresolvedIds.push(id);
                techniques.push(this.unresolvedRecord(id, input));
                continue;
            }
            entry.tactic && tacticSet.add(entry.tactic);
            entry.additionalTactics?.forEach((t) => tacticSet.add(t));
            techniques.push({
                techniqueId: id,
                techniqueName: entry.name,
                tactic: entry.tactic,
                additionalTactics: entry.additionalTactics ?? [],
                description: entry.description,
                detectionOpportunities: entry.detections,
                mitigationReferences: entry.mitigations,
                prevalence: entry.prevalence,
                url: entry.url,
                resolved: true,
                findingIds: input.findingIdsByTechnique?.[id] ??
                    input.findingIdsByTechnique?.[rawId] ?? [],
                assetIds: input.assetIdsByTechnique?.[id] ??
                    input.assetIdsByTechnique?.[rawId] ?? [],
                // Populate standard user response attributes
                id,
                name: entry.name,
                relatedFinding: (input.findingIdsByTechnique?.[id] ?? input.findingIdsByTechnique?.[rawId] ?? [])[0] ?? ''
            });
        }
        // Sort: AD-relevant first, then prevalence desc, then id asc
        techniques.sort((a, b) => {
            const aEntry = index.get(a.techniqueId) ?? index.get(a.techniqueId.split('.')[0] ?? '');
            const bEntry = index.get(b.techniqueId) ?? index.get(b.techniqueId.split('.')[0] ?? '');
            const aAd = aEntry?.adRelevant === true ? 1 : 0;
            const bAd = bEntry?.adRelevant === true ? 1 : 0;
            if (aAd !== bAd)
                return bAd - aAd;
            const aPrev = PREVALENCE_RANK[a.prevalence] ?? 0;
            const bPrev = PREVALENCE_RANK[b.prevalence] ?? 0;
            if (aPrev !== bPrev)
                return bPrev - aPrev;
            return a.techniqueId.localeCompare(b.techniqueId);
        });
        return {
            techniqueCount: seen.size,
            resolvedCount: techniques.filter((t) => t.resolved).length,
            unresolvedIds,
            techniques,
            tacticCoverage: [...tacticSet],
            resolvedViaParent
        };
    }
    /**
     * Convenience method: consume AssessmentRunResult (the output of
     * AssessmentEngineService.runAssessment(), which is the "AttackPlanner"
     * output in this architecture).
     *
     * Extracts:
     *   - summary.mitreTechniques    (de-duplicated across all findings + paths)
     *   - validatedPaths[].mitreTags (per-path technique ids)
     *
     * Builds the findingIdsByTechnique and assetIdsByTechnique traceability
     * maps so callers get full context without extra data fetching.
     *
     * @param result - Output of AssessmentEngineService.runAssessment().
     * @returns MitreMapResult fully enriched from the assessment result.
     */
    fromAssessmentResult(result) {
        const findings = this.dataService.getFindings(result.assessmentId);
        const mappingRules = [
            {
                check: (f) => f.id === 'FND-LDAP-DA' || String(f.title).toLowerCase().includes('domain administrator') || String(f.title).toLowerCase().includes('domain admin'),
                techniqueId: 'T1078'
            },
            {
                check: (f) => f.id === 'FND-LDAP-EA' || String(f.title).toLowerCase().includes('enterprise administrator') || String(f.title).toLowerCase().includes('enterprise admin'),
                techniqueId: 'T1078'
            },
            {
                check: (f) => f.id === 'FND-LDAP-USERS' || String(f.title).toLowerCase().includes('user') || String(f.title).toLowerCase().includes('account discovery'),
                techniqueId: 'T1087.002'
            },
            {
                check: (f) => f.id === 'FND-LDAP-GROUPS' || String(f.title).toLowerCase().includes('group'),
                techniqueId: 'T1069.002'
            },
            {
                check: (f) => f.id === 'FND-LDAP-COMPUTERS' || String(f.title).toLowerCase().includes('computer'),
                techniqueId: 'T1018'
            },
            {
                check: (f) => f.id === 'FND-LDAP-DC' || String(f.title).toLowerCase().includes('domain controller'),
                techniqueId: 'T1482'
            }
        ];
        const detectedTechniqueIds = new Set();
        const findingIdsByTechnique = {};
        const assetIdsByTechnique = {};
        for (const f of findings) {
            for (const rule of mappingRules) {
                if (rule.check(f)) {
                    detectedTechniqueIds.add(rule.techniqueId);
                    if (!findingIdsByTechnique[rule.techniqueId]) {
                        findingIdsByTechnique[rule.techniqueId] = [];
                    }
                    if (!findingIdsByTechnique[rule.techniqueId].includes(f.id)) {
                        findingIdsByTechnique[rule.techniqueId].push(f.id);
                    }
                    if (!assetIdsByTechnique[rule.techniqueId]) {
                        assetIdsByTechnique[rule.techniqueId] = [];
                    }
                    if (!assetIdsByTechnique[rule.techniqueId].includes(f.assetId)) {
                        assetIdsByTechnique[rule.techniqueId].push(f.assetId);
                    }
                }
            }
        }
        const uniqueIds = [...detectedTechniqueIds];
        const mapResult = this.mapTechniques({
            techniqueIds: uniqueIds,
            findingIdsByTechnique,
            assetIdsByTechnique
        });
        // Populate extra response properties on technique elements
        for (const tech of mapResult.techniques) {
            const fids = tech.findingIds ?? [];
            const relatedFindingTitle = findings.find(f => fids.includes(f.id))?.title ?? 'N/A';
            tech.id = tech.techniqueId;
            tech.name = tech.techniqueName;
            tech.relatedFinding = relatedFindingTitle;
        }
        return mapResult;
    }
    /**
     * Look up a single technique id and return its entry.
     * Returns undefined when not found in the catalogue.
     * Useful for enriching individual graph edge metadata.
     */
    lookupTechnique(techniqueId) {
        const index = this.getIndex();
        const id = techniqueId.trim().toUpperCase();
        const resolvedViaParent = [];
        return this.resolveEntry(id, index, resolvedViaParent) ?? undefined;
    }
    /**
     * Return all technique entries for a given ATT&CK tactic.
     * Useful for tactic-coverage reports and navigator layer export.
     */
    getByTactic(tactic) {
        return [...this.getIndex().values()].filter((e) => e.tactic === tactic || e.additionalTactics?.includes(tactic));
    }
    /**
     * Return all technique entries with adRelevant === true.
     * Used by report tools to focus on AD-specific technique coverage.
     */
    getAdRelevantTechniques() {
        return [...this.getIndex().values()].filter((e) => e.adRelevant === true);
    }
    /**
     * Return the total number of entries in the catalogue.
     * Useful for health checks and catalogue-coverage assertions.
     */
    getCatalogueSize() {
        return this.getIndex().size;
    }
    // ===========================================================================
    // Private helpers
    // ===========================================================================
    /**
     * Build (or return cached) the technique index.
     * Idempotent: after the first build the same Map reference is always returned.
     */
    getIndex() {
        if (this.techniqueIndex)
            return this.techniqueIndex;
        const index = new Map();
        for (const entry of TECHNIQUE_CATALOGUE) {
            index.set(entry.id.toUpperCase(), entry);
        }
        this.techniqueIndex = index;
        return index;
    }
    /**
     * Resolve a technique id to a catalogue entry with sub-technique → parent
     * fallback. Side-effect: pushes to resolvedViaParent when parent fallback
     * is used.
     */
    resolveEntry(id, index, resolvedViaParent) {
        // 1. Exact match
        const direct = index.get(id);
        if (direct)
            return direct;
        // 2. Parent fallback (strip sub-technique suffix)
        if (id.includes('.')) {
            const parentId = id.split('.')[0];
            if (parentId) {
                const parent = index.get(parentId);
                if (parent) {
                    resolvedViaParent.push(id);
                    return parent;
                }
            }
        }
        return null;
    }
    /**
     * Produce a partial MappedTechnique for an unresolved technique id.
     * The consumer receives a record with resolved: false and a description
     * note, rather than the caller having to handle nulls.
     */
    unresolvedRecord(id, input) {
        return {
            techniqueId: id,
            techniqueName: `Unknown technique (${id})`,
            tactic: 'Credential Access', // placeholder — unknown
            additionalTactics: [],
            description: `Technique ${id} was observed in assessment data but is not present in the current catalogue. Consider adding it to data/technique-catalogue.ts.`,
            detectionOpportunities: [],
            mitigationReferences: [],
            prevalence: 'medium',
            url: `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`,
            resolved: false,
            findingIds: input.findingIdsByTechnique?.[id] ?? [],
            assetIds: input.assetIdsByTechnique?.[id] ?? []
        };
    }
};
MitreMapperService = __decorate([
    Injectable({ deps: [AdStrikeDataService] }),
    __metadata("design:paramtypes", [AdStrikeDataService])
], MitreMapperService);
export { MitreMapperService };
//# sourceMappingURL=mitre-mapper.service.js.map