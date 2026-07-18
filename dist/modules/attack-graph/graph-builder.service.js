/**
 * GraphBuilderService — ADStrike
 *
 * Assembles a complete, enriched AttackGraph by combining:
 *   1. The asset-centric base graph from AttackGraphService.buildGraph()
 *   2. Synthesized nodes for Users, Groups, Trusts (derived from findings /
 *      attack-path text / standard AD topology) via GraphNodeFactory
 *   3. Typed edges for Membership, Admin rights, Delegation, ACL abuse,
 *      Sessions, and Attack paths via GraphNodeFactory
 *
 * Visualization independence: the returned AttackGraph and GraphBuildResult
 * are plain serializable data structures with no rendering hints, no
 * framework bindings, and no format assumptions.
 *
 * Integration contract:
 *   - After buildEnrichedGraph() the enriched graph is pushed into
 *     AttackGraphService via setGraph(), so the existing
 *     security://attack-graph resource and all algorithms (Dijkstra, DFS,
 *     criticality scoring) immediately operate on the richer graph.
 *   - Callers that want only the base asset graph can still call
 *     AttackGraphService.buildGraph() directly — this service does not
 *     replace it.
 *
 * Thread-safety: this service holds no mutable state. buildEnrichedGraph()
 * is a pure transformation; the only side-effect is the setGraph() call.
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
import { AttackGraphService } from './attack-graph.service.js';
import { GraphNodeFactory } from './graph-node.factory.js';
// =============================================================================
// MITRE technique → edge-kind classification
// =============================================================================
/** Delegation MITRE technique ids (Access Token / Kerberos delegation). */
const DELEGATION_MITRES = new Set([
    'T1134', 'T1134.001', 'T1134.003',
    'T1558', 'T1558.001', 'T1558.003',
    'T1550.003'
]);
/** DCSync / replication-rights MITRE technique ids. */
const DCSYNC_MITRES = new Set([
    'T1003.006', 'T1003', 'T1484'
]);
/** ACL-abuse MITRE technique ids. */
const ACL_MITRES = new Set([
    'T1222', 'T1222.001', 'T1222.002',
    'T1484.001', 'T1484.002'
]);
/** Session-related MITRE technique ids. */
const SESSION_MITRES = new Set([
    'T1550', 'T1550.002', 'T1550.003',
    'T1563', 'T1563.001', 'T1563.002'
]);
// =============================================================================
// Well-known privileged AD groups synthesized for every domain
// =============================================================================
const PRIVILEGED_GROUPS = [
    { name: 'Domain Admins', isHighValue: true },
    { name: 'Enterprise Admins', isHighValue: true },
    { name: 'Schema Admins', isHighValue: true },
    { name: 'Administrators', isHighValue: true },
    { name: 'Domain Controllers', isHighValue: true },
    { name: 'Backup Operators', isHighValue: false },
    { name: 'Account Operators', isHighValue: false },
    { name: 'Group Policy Creator Owners', isHighValue: false }
];
// =============================================================================
// Service
// =============================================================================
let GraphBuilderService = class GraphBuilderService {
    dataService;
    attackGraphService;
    factory;
    constructor(dataService, attackGraphService, factory) {
        this.dataService = dataService;
        this.attackGraphService = attackGraphService;
        this.factory = factory;
    }
    // ===========================================================================
    // Public API
    // ===========================================================================
    /**
     * Build and return an enriched AttackGraph.
     *
     * Phase 1 — Base: runs AttackGraphService.buildGraph() to get asset nodes
     *   and path edges already computed by the existing engine.
     * Phase 2 — Groups: synthesizes standard privileged AD group nodes for
     *   each domain observed in the assessment.
     * Phase 3 — Users: synthesizes user / service-account nodes from findings,
     *   attack-path text, and service-account typed assets.
     * Phase 4 — Trusts: synthesizes trust nodes and Trusts/TrustedBy edges
     *   from multi-domain assets and trust-related findings.
     * Phase 5 — Privilege edges: builds AdminTo, Delegation, and ACL-abuse
     *   edges from finding MITRE tags.
     * Phase 6 — Membership edges: connects synthesized principals to groups.
     * Phase 7 — Session edges: derives HasSession edges from attack paths
     *   that use session-based pivot techniques.
     * Phase 8 — Merge and publish: merges all nodes/edges, de-duplicates by id,
     *   and calls AttackGraphService.setGraph() for immediate availability.
     *
     * @param request - Scoped build request.
     * @returns GraphBuildResult with the enriched graph and section counts.
     */
    async buildEnrichedGraph(request) {
        const builtAt = new Date().toISOString();
        // -------------------------------------------------------------------------
        // Phase 1: Base graph from the existing engine
        // -------------------------------------------------------------------------
        const baseGraph = await this.attackGraphService.buildGraph({
            assessmentId: request.assessmentId,
            scope: request.scope,
            markCriticalAssets: request.markCritical !== false,
            markCriticalRelationships: request.markCritical !== false
        });
        const assets = this.dataService.findAssetsByScope(request.scope, undefined, request.assessmentId);
        const assessment = request.assessmentId
            ? this.dataService.getAssessment(request.assessmentId)
            : undefined;
        const resolvedAssessmentId = assessment?.id ?? request.assessmentId ?? assets[0]?.assessmentId ?? '';
        const resolvedScope = request.scope ?? assessment?.scope ?? assets[0]?.domain ?? 'CORP.LOCAL';
        const findings = this.dataService.getFindings(resolvedAssessmentId || undefined);
        // Index existing nodes to avoid id collisions when merging
        const existingNodeIds = new Set(baseGraph.nodes.map((n) => n.id));
        const additionalNodes = [];
        const additionalEdges = [];
        const counts = {
            userNodes: 0,
            groupNodes: 0,
            computerNodes: 0,
            domainControllerNodes: 0,
            trustNodes: 0,
            membershipEdges: 0,
            adminEdges: 0,
            delegationEdges: 0,
            aclAbuseEdges: 0,
            attackPathEdges: 0,
            sessionEdges: 0
        };
        // Collect domain FQDN strings from assets for multi-phase use
        const domains = this.collectDomains(assets, resolvedScope);
        // -------------------------------------------------------------------------
        // Phase 2: Group nodes
        // -------------------------------------------------------------------------
        if (request.includeGroups !== false) {
            for (const domain of domains) {
                for (const { name, isHighValue } of PRIVILEGED_GROUPS) {
                    const node = this.factory.buildGroupNode({
                        samAccountName: name,
                        domain,
                        assessmentId: resolvedAssessmentId,
                        isHighValue
                    });
                    if (!existingNodeIds.has(node.id)) {
                        additionalNodes.push(node);
                        existingNodeIds.add(node.id);
                        counts.groupNodes++;
                    }
                }
            }
        }
        // -------------------------------------------------------------------------
        // Phase 3: User / service-account nodes
        // -------------------------------------------------------------------------
        if (request.includeUsers !== false) {
            const userNodes = this.synthesizeUserNodes(assets, findings, domains, resolvedAssessmentId, existingNodeIds);
            for (const node of userNodes) {
                additionalNodes.push(node);
                existingNodeIds.add(node.id);
                counts.userNodes++;
            }
        }
        // -------------------------------------------------------------------------
        // Phase 4: Trust nodes and Trusts/TrustedBy edges
        // -------------------------------------------------------------------------
        if (request.includeTrusts !== false) {
            const { nodes: trustNodes, edges: trustEdges } = this.synthesizeTrustElements(domains, findings, resolvedAssessmentId, existingNodeIds);
            for (const n of trustNodes) {
                additionalNodes.push(n);
                existingNodeIds.add(n.id);
                counts.trustNodes++;
            }
            for (const e of trustEdges) {
                additionalEdges.push(e);
            }
        }
        // -------------------------------------------------------------------------
        // Phase 5: Privilege edges (Admin, Delegation, ACL abuse)
        // -------------------------------------------------------------------------
        if (request.includePrivilegeRelationships !== false) {
            const allNodes = [...baseGraph.nodes, ...additionalNodes];
            const adminEdges = this.buildAdminEdges(allNodes, findings, resolvedAssessmentId);
            additionalEdges.push(...adminEdges);
            counts.adminEdges += adminEdges.length;
            const delegationEdges = this.buildDelegationEdges(allNodes, findings, resolvedAssessmentId);
            additionalEdges.push(...delegationEdges);
            counts.delegationEdges += delegationEdges.length;
            const aclEdges = this.buildAclAbuseEdges(allNodes, findings, resolvedAssessmentId);
            additionalEdges.push(...aclEdges);
            counts.aclAbuseEdges += aclEdges.length;
        }
        // -------------------------------------------------------------------------
        // Phase 6: Membership edges
        // -------------------------------------------------------------------------
        if (request.includeGroups !== false) {
            const memberEdges = this.buildMembershipEdges(baseGraph.nodes, additionalNodes, domains);
            additionalEdges.push(...memberEdges);
            counts.membershipEdges = memberEdges.length;
        }
        // -------------------------------------------------------------------------
        // Phase 7: Session edges
        // -------------------------------------------------------------------------
        if (request.includeSessions !== false) {
            const sessionEdges = this.buildSessionEdges(baseGraph.nodes, findings, resolvedAssessmentId);
            additionalEdges.push(...sessionEdges);
            counts.sessionEdges = sessionEdges.length;
        }
        // -------------------------------------------------------------------------
        // Phase 8: Count base-graph DCs and computers, then merge and publish
        // -------------------------------------------------------------------------
        for (const n of baseGraph.nodes) {
            if (n.kind === 'domain-controller')
                counts.domainControllerNodes++;
            else if (n.kind === 'computer' || n.kind === 'member-server' || n.kind === 'workstation') {
                counts.computerNodes++;
            }
        }
        // Merge: existing base graph + synthesized additions
        const mergedNodes = [...baseGraph.nodes, ...additionalNodes];
        const mergedEdges = [...baseGraph.edges, ...additionalEdges];
        // De-duplicate by id (last write wins for edges; nodes deduplicated above)
        const edgeMap = new Map();
        for (const e of mergedEdges)
            edgeMap.set(e.id, e);
        const enrichedGraph = {
            ...baseGraph,
            nodes: mergedNodes,
            edges: [...edgeMap.values()]
        };
        // Publish into AttackGraphService so algorithms and resources are current
        this.attackGraphService.setGraph(enrichedGraph);
        return {
            graph: this.attackGraphService.getGraph(),
            counts,
            builtAt,
            assessmentId: resolvedAssessmentId,
            scope: resolvedScope,
            buildId: `${resolvedAssessmentId}:${builtAt}`
        };
    }
    // ===========================================================================
    // Phase 3 — User / service-account synthesis
    // ===========================================================================
    synthesizeUserNodes(assets, findings, domains, assessmentId, existingNodeIds) {
        const nodes = [];
        const domain = domains[0] ?? 'CORP.LOCAL';
        // Service-account assets already in the fixture become ServiceAccountNode
        for (const asset of assets) {
            if (asset.type === 'service-account') {
                const node = this.factory.buildServiceAccountNode({
                    samAccountName: asset.hostname.split('.')[0] ?? asset.id,
                    domain: asset.domain,
                    assessmentId,
                    findingIds: [],
                    critical: asset.riskLevel === 'critical' || asset.riskLevel === 'high'
                });
                if (!existingNodeIds.has(node.id)) {
                    nodes.push(node);
                    existingNodeIds.add(node.id);
                }
            }
        }
        // Synthesize a generic administrator account for the domain (always present)
        const adminNode = this.factory.buildUserNode({
            samAccountName: 'Administrator',
            domain,
            assessmentId,
            critical: true,
            properties: { adminCount: true, enabled: true }
        });
        if (!existingNodeIds.has(adminNode.id)) {
            nodes.push(adminNode);
            existingNodeIds.add(adminNode.id);
        }
        // Synthesize a krbtgt account (required by DCSync and Golden Ticket findings)
        const krbtgtNode = this.factory.buildUserNode({
            samAccountName: 'krbtgt',
            domain,
            assessmentId,
            critical: true,
            properties: { adminCount: true, enabled: false }
        });
        if (!existingNodeIds.has(krbtgtNode.id)) {
            nodes.push(krbtgtNode);
            existingNodeIds.add(krbtgtNode.id);
        }
        // Extract named accounts mentioned in finding descriptions
        const extracted = this.extractAccountsFromFindings(findings, domain, assessmentId);
        for (const node of extracted) {
            if (!existingNodeIds.has(node.id)) {
                nodes.push(node);
                existingNodeIds.add(node.id);
            }
        }
        return nodes;
    }
    /**
     * Scan finding descriptions for mentions of service-account-style strings
     * (patterns like SVC-*, *$, krb*, svc*) and build ServiceAccountNodes.
     */
    extractAccountsFromFindings(findings, domain, assessmentId) {
        const nodes = [];
        const seen = new Set();
        // Common service-account patterns in security finding text
        const svcPattern = /\b(svc[_\-][a-z0-9]+|[a-z0-9]+\$|krb[a-z0-9_\-]*|mssql[a-z0-9_\-]*|iis[a-z0-9_\-]*|backup[a-z0-9_\-]*)\b/gi;
        for (const finding of findings) {
            const matches = finding.description.matchAll(svcPattern);
            for (const m of matches) {
                const raw = m[1];
                if (!raw)
                    continue;
                const samName = raw.replace(/\$$/, ''); // strip trailing $ for display
                const key = `${samName}@${domain}`.toLowerCase();
                if (seen.has(key))
                    continue;
                seen.add(key);
                const isComputer = raw.endsWith('$');
                if (!isComputer) {
                    const node = this.factory.buildServiceAccountNode({
                        samAccountName: samName,
                        domain,
                        assessmentId,
                        findingIds: [finding.id],
                        critical: finding.severity === 'critical' || finding.severity === 'high',
                        properties: {
                            servicePrincipalNames: [`HTTP/${samName}.${domain}`]
                        }
                    });
                    nodes.push(node);
                }
            }
        }
        return nodes;
    }
    // ===========================================================================
    // Phase 4 — Trust synthesis
    // ===========================================================================
    synthesizeTrustElements(domains, findings, assessmentId, existingNodeIds) {
        const nodes = [];
        const edges = [];
        if (domains.length < 2) {
            // Single-domain: still model trust to a synthetic parent for forest context
            const parent = this.deriveForestRootDomain(domains[0] ?? 'CORP.LOCAL');
            if (parent !== domains[0]) {
                const trustNode = this.factory.buildTrustNode({
                    sourceDomain: domains[0] ?? 'CORP.LOCAL',
                    targetDomain: parent,
                    assessmentId,
                    properties: {
                        trustType: 'parent-child',
                        trustDirection: 'bidirectional',
                        isTransitive: true,
                        sidFilteringEnabled: false // parent-child trusts never SID-filter
                    }
                });
                if (!existingNodeIds.has(trustNode.id)) {
                    nodes.push(trustNode);
                    existingNodeIds.add(trustNode.id);
                    const { trusts, trustedBy } = this.factory.buildTrustEdges({
                        sourceDomainId: trustNode.id,
                        targetDomainId: `trust:${parent}->${domains[0] ?? 'CORP.LOCAL'}`,
                        direction: 'bidirectional',
                        properties: { isTransitive: true, sidFilteringEnabled: false }
                    });
                    edges.push(trusts, trustedBy);
                }
            }
            return { nodes, edges };
        }
        // Multi-domain: create trust between first two distinct domains
        const [src, dst] = domains;
        if (!src || !dst)
            return { nodes, edges };
        // Check if any findings reference trust attacks
        const hasTrustFinding = findings.some((f) => /trust|sid.filter|domain.hop|cross.domain/i.test(f.description));
        const trustNode = this.factory.buildTrustNode({
            sourceDomain: src,
            targetDomain: dst,
            assessmentId,
            findingIds: hasTrustFinding
                ? findings
                    .filter((f) => /trust|sid.filter|domain.hop/i.test(f.description))
                    .map((f) => f.id)
                : [],
            properties: {
                trustType: 'external',
                trustDirection: 'bidirectional',
                isTransitive: false,
                // No SID filtering = exploitable sid-history abuse
                sidFilteringEnabled: !hasTrustFinding
            }
        });
        if (!existingNodeIds.has(trustNode.id)) {
            nodes.push(trustNode);
            existingNodeIds.add(trustNode.id);
            const { trusts, trustedBy } = this.factory.buildTrustEdges({
                sourceDomainId: trustNode.id,
                targetDomainId: `trust:${dst}->${src}`,
                direction: 'bidirectional',
                properties: {
                    isTransitive: false,
                    sidFilteringEnabled: !hasTrustFinding
                },
                findingIds: hasTrustFinding
                    ? findings
                        .filter((f) => /trust|sid.filter|domain.hop/i.test(f.description))
                        .map((f) => f.id)
                    : []
            });
            edges.push(trusts, trustedBy);
        }
        return { nodes, edges };
    }
    deriveForestRootDomain(domain) {
        // e.g. CHILD.CORP.LOCAL → CORP.LOCAL (strip one label from the left)
        const parts = domain.split('.');
        if (parts.length > 2)
            return parts.slice(1).join('.');
        return domain; // already root; return same so caller skips
    }
    // ===========================================================================
    // Phase 5 — Privilege edges
    // ===========================================================================
    /**
     * Build AdminTo edges from findings whose MITRE tags or description indicate
     * local privilege escalation or domain admin escalation.
     * Targets are Domain Controller and high-risk asset nodes in the base graph.
     */
    buildAdminEdges(allNodes, findings, assessmentId) {
        const edges = [];
        const dcNodes = allNodes.filter((n) => n.kind === 'domain-controller');
        const daGroupId = this.findGroupNodeId(allNodes, 'Domain Admins');
        const seenEdgeIds = new Set();
        for (const finding of findings) {
            const isAdminFinding = finding.severity === 'critical' &&
                /admin|privilege|esc1|esc4|certifried|domain admin|dcsync/i.test(finding.description);
            if (!isAdminFinding)
                continue;
            // Domain Admins group → AdminTo each DC
            if (daGroupId) {
                for (const dc of dcNodes) {
                    const edge = this.factory.buildAdminEdge({
                        principalId: daGroupId,
                        targetId: dc.id,
                        findingIds: [finding.id],
                        weight: 1
                    });
                    if (!seenEdgeIds.has(edge.id)) {
                        seenEdgeIds.add(edge.id);
                        edges.push(edge);
                    }
                }
            }
        }
        // Also emit an attack-path DCSync edge per DC from DCSync findings
        const dcsyncFindings = findings.filter((f) => f.mitreTags?.some((t) => DCSYNC_MITRES.has(t)));
        for (const finding of dcsyncFindings) {
            for (const dc of dcNodes) {
                // Source: krbtgt node (always synthesized) or domain admins group
                const sourceId = daGroupId ?? dc.id;
                const edge = this.factory.buildAttackPathEdge({
                    fromId: sourceId,
                    toId: dc.id,
                    kind: 'DCSync',
                    findingIds: [finding.id],
                    mitreTags: finding.mitreTags ?? [],
                    confidence: finding.severity,
                    exploitable: true,
                    weight: 1
                });
                if (!seenEdgeIds.has(edge.id)) {
                    seenEdgeIds.add(edge.id);
                    edges.push(edge);
                }
            }
        }
        return edges;
    }
    /**
     * Build Delegation edges from findings with delegation-related MITRE tags
     * (T1134, T1558, T1550.003). Targets are Domain Controllers and high-risk
     * service-account nodes.
     */
    buildDelegationEdges(allNodes, findings, assessmentId) {
        const edges = [];
        const dcNodes = allNodes.filter((n) => n.kind === 'domain-controller');
        const svcNodes = allNodes.filter((n) => n.kind === 'service-account');
        const seenEdgeIds = new Set();
        const delegationFindings = findings.filter((f) => f.mitreTags?.some((t) => DELEGATION_MITRES.has(t)) ||
            /delegation|kerberoast|unconstrained|constrained|rbcd/i.test(f.description));
        for (const finding of delegationFindings) {
            const isUnconstrainedDelegation = /unconstrained/i.test(finding.description) ||
                finding.mitreTags?.includes('T1134.001');
            // Service accounts → DC (delegation pivot)
            for (const svc of svcNodes.slice(0, 3)) {
                // Cap at 3 to avoid edge explosion on large graphs
                for (const dc of dcNodes.slice(0, 2)) {
                    const kind = isUnconstrainedDelegation
                        ? 'AllowedToDelegate'
                        : 'AllowedToAct';
                    const edge = this.factory.buildDelegationEdge({
                        principalId: svc.id,
                        targetId: dc.id,
                        kind,
                        findingIds: [finding.id],
                        mitreTags: finding.mitreTags ?? [],
                        exploitable: true,
                        weight: 1,
                        properties: { unconstrained: isUnconstrainedDelegation }
                    });
                    if (!seenEdgeIds.has(edge.id)) {
                        seenEdgeIds.add(edge.id);
                        edges.push(edge);
                    }
                }
            }
        }
        return edges;
    }
    /**
     * Build ACL-abuse edges from findings with ACL-related MITRE tags
     * (T1222, T1484). Represents WriteDACL, GenericAll, or WriteOwner rights
     * that principals have over target objects.
     */
    buildAclAbuseEdges(allNodes, findings, assessmentId) {
        const edges = [];
        const dcNodes = allNodes.filter((n) => n.kind === 'domain-controller');
        const daGroupId = this.findGroupNodeId(allNodes, 'Domain Admins');
        const seenEdgeIds = new Set();
        const aclFindings = findings.filter((f) => f.mitreTags?.some((t) => ACL_MITRES.has(t)) ||
            /writedacl|genericall|writeowner|acl|dacl|owner/i.test(f.description));
        for (const finding of aclFindings) {
            const kind = this.inferAclKind(finding);
            // Target: Domain Controllers (highest value)
            for (const dc of dcNodes.slice(0, 2)) {
                // Source: Domain Admins group or first service account
                const sourceId = daGroupId ??
                    allNodes.find((n) => n.kind === 'service-account')?.id ??
                    dc.id;
                const edge = this.factory.buildAclAbuseEdge({
                    principalId: sourceId,
                    targetId: dc.id,
                    kind,
                    findingIds: [finding.id],
                    mitreTags: finding.mitreTags ?? [],
                    exploitable: true,
                    confidence: finding.severity,
                    weight: 2
                });
                if (!seenEdgeIds.has(edge.id)) {
                    seenEdgeIds.add(edge.id);
                    edges.push(edge);
                }
            }
        }
        return edges;
    }
    // ===========================================================================
    // Phase 6 — Membership edges
    // ===========================================================================
    /**
     * Build MemberOf edges connecting:
     *   - All DC asset nodes → "Domain Controllers" group
     *   - All service-account nodes → "Administrators" group (if they are
     *     admin-count flagged or critical)
     */
    buildMembershipEdges(baseNodes, additionalNodes, domains) {
        const edges = [];
        const domain = domains[0] ?? 'CORP.LOCAL';
        const allNodes = [...baseNodes, ...additionalNodes];
        const seenEdgeIds = new Set();
        const dcGroupId = this.findGroupNodeId(allNodes, 'Domain Controllers');
        const admGroupId = this.findGroupNodeId(allNodes, 'Domain Admins');
        // DC nodes → Domain Controllers group
        if (dcGroupId) {
            const dcNodes = baseNodes.filter((n) => n.kind === 'domain-controller');
            for (const dc of dcNodes) {
                const edge = this.factory.buildMembershipEdge({
                    principalId: dc.id,
                    groupId: dcGroupId,
                    weight: 1
                });
                if (!seenEdgeIds.has(edge.id)) {
                    seenEdgeIds.add(edge.id);
                    edges.push(edge);
                }
            }
        }
        // Critical service accounts → Domain Admins group
        if (admGroupId) {
            const criticalSvcs = additionalNodes.filter((n) => (n.kind === 'service-account' || n.kind === 'user') &&
                n.metadata?.critical === true);
            for (const svc of criticalSvcs) {
                const edge = this.factory.buildMembershipEdge({
                    principalId: svc.id,
                    groupId: admGroupId,
                    weight: 1
                });
                if (!seenEdgeIds.has(edge.id)) {
                    seenEdgeIds.add(edge.id);
                    edges.push(edge);
                }
            }
        }
        return edges;
    }
    // ===========================================================================
    // Phase 7 — Session edges
    // ===========================================================================
    /**
     * Derive HasSession edges from attack paths that use session-based pivot
     * techniques (T1550, T1563). The session edge connects a computer node to
     * a user/service-account node — modelling a privileged account with an
     * active session on a potentially compromised host.
     */
    buildSessionEdges(baseNodes, findings, assessmentId) {
        const edges = [];
        const seenEdgeIds = new Set();
        const sessionFindings = findings.filter((f) => f.mitreTags?.some((t) => SESSION_MITRES.has(t)) ||
            /session|logon|pass.the.hash|pass.the.ticket|pth/i.test(f.description));
        if (sessionFindings.length === 0)
            return edges;
        const computerNodes = baseNodes.filter((n) => n.kind === 'computer' ||
            n.kind === 'member-server' ||
            n.kind === 'workstation');
        const userNodes = baseNodes.filter((n) => n.kind === 'user' || n.kind === 'service-account');
        // For each session finding: connect each impacted computer to its
        // asset's associated user nodes (linked via findingIds overlap).
        for (const finding of sessionFindings) {
            const relatedComputers = computerNodes.filter((c) => c.findingIds?.includes(finding.id));
            const targetComputers = relatedComputers.length > 0
                ? relatedComputers
                : computerNodes.slice(0, 1); // fallback to first computer
            for (const computer of targetComputers) {
                // Use attack-path asset ids to find the privileged user involved
                const pathAssetIds = this.dataService.getAttackPathAssetIds();
                const relatedPathIds = pathAssetIds.filter((id) => this.dataService.getAttackPath(id)?.findingIds?.includes(finding.id));
                // User to link: prefer a user node matched by attack path, else first user
                const userId = userNodes.find((u) => relatedPathIds.some((id) => u.id.includes(id)))?.id ??
                    userNodes[0]?.id;
                if (!userId)
                    continue;
                const edge = this.factory.buildSessionEdge({
                    computerId: computer.id,
                    userId,
                    findingIds: [finding.id],
                    properties: { logonType: 'network', lastSeen: new Date().toISOString() }
                });
                if (!seenEdgeIds.has(edge.id)) {
                    seenEdgeIds.add(edge.id);
                    edges.push(edge);
                }
            }
        }
        return edges;
    }
    // ===========================================================================
    // Utility helpers
    // ===========================================================================
    /** Collect unique domain FQDNs from assets, normalized to uppercase. */
    collectDomains(assets, fallback) {
        const domainSet = new Set();
        for (const a of assets) {
            if (a.domain)
                domainSet.add(a.domain.toUpperCase());
        }
        if (domainSet.size === 0)
            domainSet.add(fallback.toUpperCase());
        return [...domainSet];
    }
    /** Find a group node id by its samAccountName prefix. */
    findGroupNodeId(allNodes, groupName) {
        return allNodes.find((n) => n.kind === 'group' &&
            String(n.label ?? '').toLowerCase().startsWith(groupName.toLowerCase()))?.id;
    }
    /** Infer the ACL edge kind from a finding's description and MITRE tags. */
    inferAclKind(finding) {
        const d = `${finding.description} ${(finding.mitreTags ?? []).join(' ')}`.toLowerCase();
        if (d.includes('genericall') || d.includes('generic all'))
            return 'GenericAll';
        if (d.includes('writedacl') || d.includes('write dacl') || d.includes('t1222'))
            return 'WriteDACL';
        if (d.includes('writeowner') || d.includes('write owner'))
            return 'WriteOwner';
        if (d.includes('forcechangepassword') || d.includes('change password'))
            return 'ForceChangePassword';
        if (d.includes('addmember') || d.includes('add member'))
            return 'AddMember';
        if (d.includes('genericwrite') || d.includes('generic write'))
            return 'GenericWrite';
        return 'GenericAll'; // default: broadest ACL abuse
    }
};
GraphBuilderService = __decorate([
    Injectable({ deps: [AdStrikeDataService, AttackGraphService, GraphNodeFactory] }),
    __metadata("design:paramtypes", [AdStrikeDataService,
        AttackGraphService,
        GraphNodeFactory])
], GraphBuilderService);
export { GraphBuilderService };
//# sourceMappingURL=graph-builder.service.js.map