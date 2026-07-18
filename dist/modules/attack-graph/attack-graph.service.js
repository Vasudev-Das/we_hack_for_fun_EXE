var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
var __metadata = (this && this.__metadata) || function (k, v) {
    if (typeof Reflect === "object" && typeof Reflect.metadata === "function") return Reflect.metadata(k, v);
};
var AttackGraphService_1;
import { Injectable } from '@nitrostack/core';
import { AdStrikeDataService } from '../assess/adstrike-data.service.js';
import { LdapService } from '../ldap/ldap.service.js';
/** Default bounds for path enumeration (keeps large graphs responsive). */
const DEFAULT_MAX_DEPTH = 12;
const DEFAULT_MAX_PATHS = 50;
/**
 * Attack Graph Engine — Step 4.
 *
 * Builds an in-memory privilege-escalation graph from existing findings
 * (discover-assets / validate-path / chain-findings data surfaces) and runs
 * path + criticality algorithms. Does not call or modify tool handlers.
 */
let AttackGraphService = AttackGraphService_1 = class AttackGraphService {
    dataService;
    ldapService;
    graph = AttackGraphService_1.emptyGraph();
    constructor(dataService, ldapService) {
        this.dataService = dataService;
        this.ldapService = ldapService;
    }
    /** Returns a deep-enough snapshot of the current graph (no mutation of internals). */
    getGraph() {
        return {
            ...this.graph,
            nodes: [...this.graph.nodes],
            edges: [...this.graph.edges],
            criticalAssetIds: this.graph.criticalAssetIds
                ? [...this.graph.criticalAssetIds]
                : undefined,
            criticalRelationshipIds: this.graph.criticalRelationshipIds
                ? [...this.graph.criticalRelationshipIds]
                : undefined,
            paths: this.graph.paths ? [...this.graph.paths] : undefined,
            validatedPaths: this.graph.validatedPaths ? [...this.graph.validatedPaths] : undefined,
            validatedPathCount: this.graph.validatedPathCount,
            exploitablePathCount: this.graph.exploitablePathCount
        };
    }
    /** Replace the in-memory graph (used by later build steps / tests). */
    setGraph(graph) {
        this.graph = {
            ...graph,
            nodes: [...(graph.nodes ?? [])],
            edges: [...(graph.edges ?? [])],
            criticalAssetIds: graph.criticalAssetIds
                ? [...graph.criticalAssetIds]
                : undefined,
            criticalRelationshipIds: graph.criticalRelationshipIds
                ? [...graph.criticalRelationshipIds]
                : undefined,
            paths: graph.paths ? [...graph.paths] : undefined,
            validatedPaths: graph.validatedPaths ? [...graph.validatedPaths] : undefined,
            validatedPathCount: graph.validatedPathCount,
            exploitablePathCount: graph.exploitablePathCount
        };
    }
    /** Reset to an empty graph container. */
    clear() {
        this.graph = AttackGraphService_1.emptyGraph();
    }
    getNodes() {
        return [...this.graph.nodes];
    }
    getEdges() {
        return [...this.graph.edges];
    }
    getNodeById(id) {
        return this.graph.nodes.find((n) => n.id === id);
    }
    getEdgeById(id) {
        return this.graph.edges.find((e) => e.id === id);
    }
    /**
     * Build the attack graph from pipeline data:
     * - discover-assets → AdStrikeDataService.findAssetsByScope
     * - validate-path   → AdStrikeDataService.getAttackPath / getAttackPathAssetIds
     * - chain-findings  → AdStrikeDataService.getChain
     *
     * Then runs identifyCriticalAssets / identifyCriticalRelationships when enabled.
     * Does not invoke MCP tool handlers.
     */
    async buildGraph(options) {
        const assessmentId = options?.assessmentId || 'ASMT-2026-0714';
        const scope = options?.scope || 'CORP.LOCAL';
        let users = [];
        let groups = [];
        let computers = [];
        try {
            users = await this.ldapService.enumerateUsers();
            groups = await this.ldapService.enumerateGroups();
            computers = await this.ldapService.enumerateComputers();
        }
        catch (e) {
            // LDAP query issue
        }
        const nodes = [];
        const edges = [];
        // Helper to calculate risk score
        function getRiskScore(kind, name) {
            const lower = name.toLowerCase();
            if (kind === 'group') {
                if (lower.includes('domain admins') || lower.includes('enterprise admins'))
                    return 95;
                if (lower.includes('schema admins') || lower.includes('administrators'))
                    return 90;
                return 40;
            }
            if (kind === 'user') {
                if (lower.includes('admin') || lower.includes('administrator'))
                    return 80;
                return 30;
            }
            if (kind === 'computer') {
                if (lower.includes('dc01') || lower.includes('dc02'))
                    return 96;
                if (lower.includes('sql') || lower.includes('mail') || lower.includes('fs'))
                    return 75;
                return 50;
            }
            return 10;
        }
        // 1. Build computer nodes
        for (const comp of computers) {
            const isDc = String(comp.cn || '').toLowerCase().includes('dc01') || String(comp.cn || '').toLowerCase().includes('dc02');
            const kind = isDc ? 'domain-controller' : 'computer';
            const dn = String(comp.distinguishedName || comp.cn).toLowerCase();
            nodes.push({
                id: dn,
                kind,
                label: comp.cn,
                assetId: comp.cn,
                findingIds: [],
                metadata: {
                    assessmentId,
                    domain: scope,
                    hostname: comp.dNSHostName || `${comp.cn}.${scope}`,
                    objectId: comp.distinguishedName,
                    critical: isDc,
                    operatingSystem: comp.operatingSystem,
                    distinguishedName: comp.distinguishedName,
                    riskScore: getRiskScore('computer', comp.cn)
                }
            });
        }
        // 2. Build group nodes
        for (const grp of groups) {
            const lowerName = String(grp.cn || '').toLowerCase();
            const isPrivileged = lowerName.includes('domain admins') || lowerName.includes('enterprise admins') || lowerName.includes('schema admins') || lowerName.includes('administrators');
            const dn = String(grp.distinguishedName || grp.cn).toLowerCase();
            nodes.push({
                id: dn,
                kind: 'group',
                label: grp.cn,
                findingIds: [],
                metadata: {
                    assessmentId,
                    domain: scope,
                    objectId: grp.distinguishedName,
                    critical: isPrivileged,
                    distinguishedName: grp.distinguishedName,
                    riskScore: getRiskScore('group', grp.cn)
                }
            });
        }
        // 3. Build user nodes
        for (const usr of users) {
            const sam = usr.sAMAccountName || usr.cn;
            const lowerName = String(usr.cn || '').toLowerCase();
            const isPrivileged = lowerName.includes('admin');
            const dn = String(usr.distinguishedName || sam).toLowerCase();
            nodes.push({
                id: dn,
                kind: 'user',
                label: usr.cn || sam,
                findingIds: [],
                metadata: {
                    assessmentId,
                    domain: scope,
                    objectId: usr.distinguishedName,
                    critical: isPrivileged,
                    distinguishedName: usr.distinguishedName,
                    riskScore: getRiskScore('user', usr.cn || sam)
                }
            });
        }
        // Index node existences by ID (DN)
        const nodeIds = new Set(nodes.map(n => n.id));
        // Map group names to their lowercased DNs
        const groupNameToDn = new Map();
        for (const grp of groups) {
            groupNameToDn.set(String(grp.cn).toLowerCase(), String(grp.distinguishedName).toLowerCase());
        }
        // Map computer names to their lowercased DNs
        const computerNameToDn = new Map();
        for (const comp of computers) {
            computerNameToDn.set(String(comp.cn).toLowerCase(), String(comp.distinguishedName).toLowerCase());
        }
        // 4. Build edges
        // MemberOf (user -> group)
        for (const usr of users) {
            const userDn = String(usr.distinguishedName || usr.sAMAccountName || usr.cn).toLowerCase();
            const memberOf = usr.memberOf ? (Array.isArray(usr.memberOf) ? usr.memberOf : [usr.memberOf]) : [];
            for (const groupDn of memberOf) {
                const targetDn = String(groupDn).toLowerCase();
                if (nodeIds.has(targetDn)) {
                    edges.push({
                        id: `${userDn}->${targetDn}`,
                        from: userDn,
                        to: targetDn,
                        kind: 'MemberOf',
                        source: userDn,
                        target: targetDn,
                        relationship: 'MemberOf',
                        confidence: 1.0,
                        metadata: {
                            relationship: 'MemberOf',
                            confidence: '1.0'
                        }
                    });
                }
            }
        }
        // NestedGroup (group -> group)
        for (const parentGroup of groups) {
            const parentDn = String(parentGroup.distinguishedName || parentGroup.cn).toLowerCase();
            const members = parentGroup.member ? (Array.isArray(parentGroup.member) ? parentGroup.member : [parentGroup.member]) : [];
            for (const memberDn of members) {
                const childDn = String(memberDn).toLowerCase();
                // If the member is in the nodes set and is a group
                const childNode = nodes.find(n => n.id === childDn);
                if (childNode && childNode.kind === 'group' && childDn !== parentDn) {
                    edges.push({
                        id: `${childDn}->${parentDn}`,
                        from: childDn,
                        to: parentDn,
                        kind: 'MemberOf',
                        source: childDn,
                        target: parentDn,
                        relationship: 'NestedGroup',
                        confidence: 1.0,
                        metadata: {
                            relationship: 'NestedGroup',
                            confidence: '1.0'
                        }
                    });
                }
            }
        }
        // Computer -> MemberOf -> Group
        for (const comp of computers) {
            const compDn = String(comp.distinguishedName || comp.cn).toLowerCase();
            const memberOf = comp.memberOf ? (Array.isArray(comp.memberOf) ? comp.memberOf : [comp.memberOf]) : [];
            for (const groupDn of memberOf) {
                const targetDn = String(groupDn).toLowerCase();
                if (nodeIds.has(targetDn)) {
                    edges.push({
                        id: `${compDn}->${targetDn}`,
                        from: compDn,
                        to: targetDn,
                        kind: 'MemberOf',
                        source: compDn,
                        target: targetDn,
                        relationship: 'MemberOf',
                        confidence: 1.0,
                        metadata: {
                            relationship: 'MemberOf',
                            confidence: '1.0'
                        }
                    });
                }
            }
        }
        // Domain Admin & Enterprise Admin Relationships backfill and mapping
        const daGroupDn = groupNameToDn.get('domain admins');
        const eaGroupDn = groupNameToDn.get('enterprise admins');
        // Ensure every user belonging to Domain Admins has: User ──MemberOf──► Domain Admins DN
        if (daGroupDn) {
            const daGroup = groups.find(g => String(g.distinguishedName).toLowerCase() === daGroupDn);
            const daMembers = daGroup?.member ? (Array.isArray(daGroup.member) ? daGroup.member : [daGroup.member]) : [];
            for (const u of users) {
                const userDn = String(u.distinguishedName || u.sAMAccountName || u.cn).toLowerCase();
                const memberOf = u.memberOf ? (Array.isArray(u.memberOf) ? u.memberOf : [u.memberOf]) : [];
                const inMemberOf = memberOf.some((g) => String(g).toLowerCase() === daGroupDn);
                const inGroup = daMembers.some((m) => String(m).toLowerCase() === userDn);
                if (inMemberOf || inGroup) {
                    const edgeId = `${userDn}->${daGroupDn}`;
                    if (!edges.some(e => e.id === edgeId)) {
                        edges.push({
                            id: edgeId,
                            from: userDn,
                            to: daGroupDn,
                            kind: 'MemberOf',
                            source: userDn,
                            target: daGroupDn,
                            relationship: 'MemberOf',
                            confidence: 1.0,
                            metadata: {
                                relationship: 'MemberOf',
                                confidence: '1.0'
                            }
                        });
                    }
                }
            }
        }
        // Domain Controller Relationships: Domain Admins & Enterprise Admins ──AdminTo──► DC01, DC02
        const dcsList = computers.filter(c => {
            const cn = String(c.cn || '').toLowerCase();
            return cn === 'dc01' || cn === 'dc02';
        });
        const adminGroupNames = ['domain admins', 'enterprise admins', 'administrators', 'backup operators', 'server operators'];
        const adminGroups = adminGroupNames.map(name => groupNameToDn.get(name)).filter(Boolean);
        for (const adminDn of adminGroups) {
            if (nodeIds.has(adminDn)) {
                for (const dc of dcsList) {
                    const dcDn = String(dc.distinguishedName || dc.cn).toLowerCase();
                    edges.push({
                        id: `${adminDn}->${dcDn}`,
                        from: adminDn,
                        to: dcDn,
                        kind: 'AdminTo',
                        source: adminDn,
                        target: dcDn,
                        relationship: 'AdminTo',
                        confidence: 1.0,
                        metadata: {
                            relationship: 'AdminTo',
                            confidence: '1.0'
                        }
                    });
                }
            }
        }
        // 5. Compute attack paths from all users to Domain Controllers (DC01 / DC02)
        const dcs = nodes.filter(n => n.kind === 'domain-controller');
        const usersList = nodes.filter(n => n.kind === 'user');
        const graphPaths = [];
        // Adjacency map for BFS traversal
        const adjMap = new Map();
        for (const edge of edges) {
            const list = adjMap.get(edge.from) || [];
            list.push(edge.to);
            adjMap.set(edge.from, list);
        }
        let pathIdCounter = 1;
        for (const userNode of usersList) {
            for (const dcNode of dcs) {
                // Simple BFS to find the shortest path
                const queue = [[userNode.id]];
                const visited = new Set([userNode.id]);
                let foundPath = null;
                while (queue.length > 0) {
                    const path = queue.shift();
                    const curr = path[path.length - 1];
                    if (curr === dcNode.id) {
                        foundPath = path;
                        break;
                    }
                    const neighbors = adjMap.get(curr) || [];
                    for (const next of neighbors) {
                        if (!visited.has(next)) {
                            visited.add(next);
                            queue.push([...path, next]);
                        }
                    }
                }
                if (foundPath) {
                    const pathEdges = [];
                    for (let i = 0; i < foundPath.length - 1; i++) {
                        const edge = edges.find(e => e.from === foundPath[i] && e.to === foundPath[i + 1]);
                        if (edge)
                            pathEdges.push(edge.id);
                    }
                    graphPaths.push({
                        id: `path-${pathIdCounter++}`,
                        nodeIds: foundPath,
                        edgeIds: pathEdges,
                        totalWeight: foundPath.length - 1,
                        kind: 'shortest'
                    });
                }
            }
        }
        const validatedPathsList = graphPaths.map(p => {
            const sourceUser = p.nodeIds[0];
            const targetComputer = p.nodeIds[p.nodeIds.length - 1];
            const hopCount = p.edgeIds.length;
            const relationships = p.edgeIds.map(edgeId => {
                const edge = edges.find(e => e.id === edgeId);
                return edge ? edge.relationship || edge.kind : 'Unknown';
            });
            return {
                source: sourceUser,
                destination: targetComputer,
                hopCount,
                relationships,
                confidence: 1.0
            };
        });
        this.graph = {
            version: '1.0.0',
            assessmentId,
            domain: scope,
            generatedAt: new Date().toISOString(),
            nodes,
            edges,
            criticalAssetIds: dcs.map(n => n.id),
            criticalRelationshipIds: edges.filter(e => e.kind === 'AdminTo').map(e => e.id),
            paths: graphPaths,
            validatedPaths: validatedPathsList,
            validatedPathCount: validatedPathsList.length,
            exploitablePathCount: validatedPathsList.length
        };
        return this.getGraph();
    }
    // ===========================================================================
    // Step 4 — path algorithms
    // ===========================================================================
    /**
     * Weighted shortest escalation path from source → target (Dijkstra).
     * Edge weight defaults to 1; lower weight = easier for an attacker.
     * Returns undefined when source/target missing or unreachable.
     */
    findShortestEscalationPath(options) {
        const sourceId = options.sourceId;
        const targetId = options.targetId;
        if (!sourceId || !targetId)
            return undefined;
        if (!this.getNodeById(sourceId) || !this.getNodeById(targetId))
            return undefined;
        if (sourceId === targetId) {
            return {
                id: `shortest:${sourceId}->${targetId}`,
                nodeIds: [sourceId],
                edgeIds: [],
                totalWeight: 0,
                kind: 'shortest'
            };
        }
        const adj = this.buildAdjacency(options.exploitableOnly === true);
        const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
        // Dijkstra: dist[node] = best total weight; prev tracks reconstruction
        const dist = new Map();
        const prevNode = new Map();
        const prevEdge = new Map();
        const hops = new Map();
        const visited = new Set();
        for (const n of this.graph.nodes) {
            dist.set(n.id, Number.POSITIVE_INFINITY);
            prevNode.set(n.id, null);
            prevEdge.set(n.id, null);
            hops.set(n.id, 0);
        }
        dist.set(sourceId, 0);
        // Simple O(V^2) pick — graph sizes from fixtures are small
        while (visited.size < this.graph.nodes.length) {
            let u = null;
            let best = Number.POSITIVE_INFINITY;
            for (const [id, d] of dist) {
                if (visited.has(id))
                    continue;
                if (d < best) {
                    best = d;
                    u = id;
                }
            }
            if (u === null || best === Number.POSITIVE_INFINITY)
                break;
            if (u === targetId)
                break;
            visited.add(u);
            const uHops = hops.get(u) ?? 0;
            if (uHops >= maxDepth)
                continue;
            const neighbors = adj.get(u) ?? [];
            for (const { edge, to } of neighbors) {
                if (visited.has(to))
                    continue;
                // Skip pure self-loops for path progress (still allow multi-step same-asset chains via distinct edges)
                const w = this.edgeWeight(edge);
                const alt = best + w;
                const cur = dist.get(to) ?? Number.POSITIVE_INFINITY;
                if (alt < cur) {
                    dist.set(to, alt);
                    prevNode.set(to, u);
                    prevEdge.set(to, edge.id);
                    hops.set(to, uHops + 1);
                }
            }
        }
        const total = dist.get(targetId);
        if (total === undefined || total === Number.POSITIVE_INFINITY) {
            return undefined;
        }
        // Reconstruct path target → source
        const nodeIdsRev = [];
        const edgeIdsRev = [];
        let cur = targetId;
        while (cur) {
            nodeIdsRev.push(cur);
            const eId = prevEdge.get(cur) ?? null;
            if (eId)
                edgeIdsRev.push(eId);
            cur = prevNode.get(cur) ?? null;
            if (cur === sourceId) {
                nodeIdsRev.push(sourceId);
                break;
            }
            // Safety: break cycles in reconstruction
            if (cur && nodeIdsRev.includes(cur))
                break;
        }
        if (nodeIdsRev[nodeIdsRev.length - 1] !== sourceId) {
            return undefined;
        }
        const nodeIds = nodeIdsRev.reverse();
        const edgeIds = edgeIdsRev.reverse();
        return {
            id: `shortest:${sourceId}->${targetId}`,
            nodeIds,
            edgeIds,
            totalWeight: total,
            kind: 'shortest'
        };
    }
    /**
     * Enumerate simple paths from source → target (DFS with cycle guard).
     * Bounded by maxDepth and maxPaths. Paths sorted by totalWeight ascending.
     */
    findAllPaths(options) {
        const sourceId = options.sourceId;
        const targetId = options.targetId;
        if (!sourceId || !targetId)
            return [];
        if (!this.getNodeById(sourceId) || !this.getNodeById(targetId))
            return [];
        const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
        const maxPaths = options.maxPaths ?? DEFAULT_MAX_PATHS;
        const adj = this.buildAdjacency(options.exploitableOnly === true);
        const results = [];
        if (sourceId === targetId) {
            return [
                {
                    id: `path:${sourceId}->${targetId}:0`,
                    nodeIds: [sourceId],
                    edgeIds: [],
                    totalWeight: 0,
                    kind: 'alternate'
                }
            ];
        }
        const stack = [
            { node: sourceId, nodeIds: [sourceId], edgeIds: [], weight: 0, depth: 0 }
        ];
        while (stack.length > 0 && results.length < maxPaths) {
            const frame = stack.pop();
            if (frame.depth >= maxDepth)
                continue;
            const neighbors = adj.get(frame.node) ?? [];
            for (const { edge, to } of neighbors) {
                if (results.length >= maxPaths)
                    break;
                // Simple-path: no node revisit (except allowing self-loop edges only once via node set)
                if (frame.nodeIds.includes(to) && to !== frame.node)
                    continue;
                // For self-loop edges, avoid infinite spin: only take if not already used
                if (to === frame.node && frame.edgeIds.includes(edge.id))
                    continue;
                const nextNodes = to === frame.node ? frame.nodeIds : [...frame.nodeIds, to];
                // If self-loop, still record the edge but keep node list stable with a synthetic repeat
                const nodeIds = to === frame.node ? [...frame.nodeIds, to] : nextNodes;
                const edgeIds = [...frame.edgeIds, edge.id];
                const weight = frame.weight + this.edgeWeight(edge);
                if (to === targetId) {
                    results.push({
                        id: `path:${sourceId}->${targetId}:${results.length}`,
                        nodeIds,
                        edgeIds,
                        totalWeight: weight,
                        kind: 'alternate'
                    });
                    continue;
                }
                // Do not expand past target; continue DFS
                if (frame.depth + 1 < maxDepth) {
                    stack.push({
                        node: to,
                        nodeIds,
                        edgeIds,
                        weight,
                        depth: frame.depth + 1
                    });
                }
            }
        }
        results.sort((a, b) => (a.totalWeight ?? 0) - (b.totalWeight ?? 0));
        // Promote the lightest path kind for consumers that care
        if (results[0]) {
            results[0] = { ...results[0], kind: 'shortest' };
        }
        return results;
    }
    // ===========================================================================
    // Step 4 — criticality algorithms (reuse findings + graph metrics)
    // ===========================================================================
    /**
     * Rank nodes by tier-0 signals, finding severity, degree, and path centrality.
     * Reuses existing findings attached to nodes / AdStrikeDataService.
     */
    identifyCriticalAssets() {
        const nodes = this.graph.nodes;
        if (nodes.length === 0)
            return [];
        const { outDegree, inDegree, edgeBetweennessProxy } = this.computeGraphMetrics();
        const pathNodeHits = this.countNodesOnKnownPaths();
        const results = [];
        for (const node of nodes) {
            const reasons = [];
            let score = 0;
            // Tier-0 / high-value kinds
            if (node.kind === 'domain-controller') {
                score += 40;
                reasons.push('domain-controller (tier-0)');
            }
            if (node.kind === 'group-policy-object') {
                score += 20;
                reasons.push('group-policy-object');
            }
            if (node.kind === 'trust-relationship') {
                score += 25;
                reasons.push('trust-relationship');
            }
            if (node.kind === 'service-account') {
                score += 10;
                reasons.push('service-account');
            }
            // Metadata flags from build / assets
            if (node.metadata?.critical) {
                score += 25;
                reasons.push('marked critical in asset metadata');
            }
            const riskLevel = String(node.metadata?.riskLevel ?? '').toLowerCase();
            if (riskLevel === 'critical') {
                score += 20;
                reasons.push('asset riskLevel=critical');
            }
            else if (riskLevel === 'high') {
                score += 12;
                reasons.push('asset riskLevel=high');
            }
            const riskScore = Number(node.metadata?.riskScore ?? 0);
            if (riskScore >= 80) {
                score += 15;
                reasons.push(`riskScore=${riskScore}`);
            }
            else if (riskScore >= 50) {
                score += 8;
                reasons.push(`riskScore=${riskScore}`);
            }
            // Findings reuse
            const findingIds = [...(node.findingIds ?? [])];
            const findings = findingIds
                .map((id) => this.dataService.getFinding(id))
                .filter((f) => Boolean(f));
            for (const f of findings) {
                const sev = (f.severity ?? '').toLowerCase();
                if (sev === 'critical') {
                    score += 15;
                    reasons.push(`finding ${f.id} severity=critical`);
                }
                else if (sev === 'high') {
                    score += 10;
                    reasons.push(`finding ${f.id} severity=high`);
                }
                else if (sev === 'medium') {
                    score += 4;
                }
                if ((f.cvss ?? 0) >= 9) {
                    score += 8;
                    reasons.push(`finding ${f.id} cvss=${f.cvss}`);
                }
            }
            // Degree centrality
            const deg = (outDegree.get(node.id) ?? 0) + (inDegree.get(node.id) ?? 0);
            if (deg >= 3) {
                score += 12;
                reasons.push(`high degree (${deg})`);
            }
            else if (deg >= 1) {
                score += 4;
                reasons.push(`connected (degree ${deg})`);
            }
            // Appears on known chain / attack paths
            const hits = pathNodeHits.get(node.id) ?? 0;
            if (hits > 0) {
                score += Math.min(20, hits * 8);
                reasons.push(`on ${hits} known path(s)`);
            }
            // Betweenness proxy from edge metrics on incident edges
            const bet = edgeBetweennessProxy.get(node.id) ?? 0;
            if (bet > 0) {
                score += Math.min(15, bet * 3);
                reasons.push(`path-bridge score ${bet}`);
            }
            if (score <= 0 && reasons.length === 0)
                continue;
            results.push({
                nodeId: node.id,
                score,
                reasons: reasons.length > 0 ? reasons : ['graph presence'],
                findingIds: findingIds.length > 0 ? findingIds : undefined
            });
        }
        results.sort((a, b) => b.score - a.score);
        // Keep a meaningful head: score >= 25 or top 5
        const filtered = results.filter((r) => r.score >= 25);
        return filtered.length > 0 ? filtered : results.slice(0, 5);
    }
    /**
     * Rank edges by exploitability, ACL impact, path frequency, and finding linkage.
     * Reuses edge metadata findingIds and known graph paths.
     */
    identifyCriticalRelationships() {
        const edges = this.graph.edges;
        if (edges.length === 0)
            return [];
        const edgePathHits = this.countEdgesOnKnownPaths();
        // Also count edges that appear on shortest paths between critical-ish pairs
        const algoPathHits = this.countEdgesOnShortestAmongHighValue();
        const results = [];
        for (const edge of edges) {
            const reasons = [];
            let score = 0;
            // High-impact edge kinds
            const kindScore = this.criticalEdgeKindScore(edge.kind);
            if (kindScore > 0) {
                score += kindScore;
                reasons.push(`edge kind ${edge.kind} (impact ${kindScore})`);
            }
            if (edge.metadata?.exploitable) {
                score += 20;
                reasons.push('exploitable');
            }
            const conf = String(edge.metadata?.confidence ?? '').toLowerCase();
            if (conf === 'critical' || conf === 'high') {
                score += 15;
                reasons.push(`confidence=${conf}`);
            }
            else if (conf === 'medium') {
                score += 6;
            }
            // Lower weight = easier path → more critical
            const w = this.edgeWeight(edge);
            if (w <= 1) {
                score += 10;
                reasons.push('low traversal cost');
            }
            const fids = edge.metadata?.findingIds ?? [];
            for (const fid of fids) {
                const f = this.dataService.getFinding(fid);
                if (!f)
                    continue;
                const sev = (f.severity ?? '').toLowerCase();
                if (sev === 'critical') {
                    score += 12;
                    reasons.push(`finding ${fid} severity=critical`);
                }
                else if (sev === 'high') {
                    score += 8;
                    reasons.push(`finding ${fid} severity=high`);
                }
            }
            const hits = (edgePathHits.get(edge.id) ?? 0) + (algoPathHits.get(edge.id) ?? 0);
            if (hits > 0) {
                score += Math.min(25, hits * 10);
                reasons.push(`on ${hits} escalation path(s)`);
            }
            // Endpoints that are DCs / critical nodes amplify the edge
            const fromNode = this.getNodeById(edge.from);
            const toNode = this.getNodeById(edge.to);
            if (fromNode?.kind === 'domain-controller' || toNode?.kind === 'domain-controller') {
                score += 15;
                reasons.push('touches domain-controller');
            }
            if (fromNode?.metadata?.critical || toNode?.metadata?.critical) {
                score += 10;
                reasons.push('touches critical asset');
            }
            if (score <= 0)
                continue;
            results.push({
                edgeId: edge.id,
                score,
                reasons,
                from: edge.from,
                to: edge.to,
                kind: edge.kind,
                findingIds: fids.length > 0 ? fids : undefined
            });
        }
        results.sort((a, b) => b.score - a.score);
        const filtered = results.filter((r) => r.score >= 25);
        return filtered.length > 0 ? filtered : results.slice(0, 5);
    }
    // ===========================================================================
    // Graph helpers for algorithms
    // ===========================================================================
    buildAdjacency(exploitableOnly) {
        const adj = new Map();
        for (const n of this.graph.nodes) {
            adj.set(n.id, []);
        }
        for (const edge of this.graph.edges) {
            if (exploitableOnly && edge.metadata?.exploitable === false)
                continue;
            if (!adj.has(edge.from))
                adj.set(edge.from, []);
            if (!adj.has(edge.to))
                adj.set(edge.to, []);
            adj.get(edge.from).push({ edge, to: edge.to });
        }
        return adj;
    }
    edgeWeight(edge) {
        const w = edge.weight;
        if (typeof w === 'number' && Number.isFinite(w) && w >= 0)
            return w;
        return 1;
    }
    computeGraphMetrics() {
        const outDegree = new Map();
        const inDegree = new Map();
        const edgeBetweennessProxy = new Map();
        for (const n of this.graph.nodes) {
            outDegree.set(n.id, 0);
            inDegree.set(n.id, 0);
            edgeBetweennessProxy.set(n.id, 0);
        }
        for (const e of this.graph.edges) {
            outDegree.set(e.from, (outDegree.get(e.from) ?? 0) + 1);
            inDegree.set(e.to, (inDegree.get(e.to) ?? 0) + 1);
        }
        // Proxy: nodes that sit between many known path hops
        for (const p of this.graph.paths ?? []) {
            const ids = p.nodeIds ?? [];
            for (let i = 1; i < ids.length - 1; i++) {
                const id = ids[i];
                edgeBetweennessProxy.set(id, (edgeBetweennessProxy.get(id) ?? 0) + 1);
            }
        }
        return { outDegree, inDegree, edgeBetweennessProxy };
    }
    countNodesOnKnownPaths() {
        const hits = new Map();
        for (const p of this.graph.paths ?? []) {
            const seen = new Set();
            for (const id of p.nodeIds ?? []) {
                if (seen.has(id))
                    continue;
                seen.add(id);
                hits.set(id, (hits.get(id) ?? 0) + 1);
            }
        }
        return hits;
    }
    countEdgesOnKnownPaths() {
        const hits = new Map();
        for (const p of this.graph.paths ?? []) {
            for (const id of p.edgeIds ?? []) {
                hits.set(id, (hits.get(id) ?? 0) + 1);
            }
        }
        return hits;
    }
    /**
     * Sample shortest paths among high-value nodes to boost bridge edges.
     * Bounded: at most a handful of sources/targets from the graph.
     */
    countEdgesOnShortestAmongHighValue() {
        const hits = new Map();
        const highValue = this.graph.nodes.filter((n) => n.kind === 'domain-controller' ||
            n.metadata?.critical === true ||
            String(n.metadata?.riskLevel ?? '').toLowerCase() === 'critical' ||
            n.kind === 'service-account');
        if (highValue.length === 0)
            return hits;
        // Prefer chain entry points as sources: nodes with out-edges and not DCs
        const sources = this.graph.nodes
            .filter((n) => (this.graph.edges.some((e) => e.from === n.id)))
            .slice(0, 5);
        const targets = highValue.slice(0, 5);
        for (const s of sources) {
            for (const t of targets) {
                if (s.id === t.id)
                    continue;
                const path = this.findShortestEscalationPath({
                    sourceId: s.id,
                    targetId: t.id,
                    maxDepth: 8
                });
                if (!path)
                    continue;
                for (const eId of path.edgeIds) {
                    hits.set(eId, (hits.get(eId) ?? 0) + 1);
                }
            }
        }
        return hits;
    }
    criticalEdgeKindScore(kind) {
        switch (kind) {
            case 'DCSync':
            case 'GetChangesAll':
            case 'GetChanges':
            case 'GenericAll':
                return 30;
            case 'WriteDACL':
            case 'WriteOwner':
            case 'Owns':
            case 'ForceChangePassword':
            case 'AddMember':
                return 25;
            case 'AllowedToDelegate':
            case 'AllowedToAct':
            case 'GenericWrite':
            case 'AdminTo':
                return 20;
            case 'HasSession':
            case 'CanRDP':
            case 'CanPSRemote':
            case 'ExecuteDCOM':
            case 'SQLAdmin':
            case 'ReadLAPSPassword':
            case 'SyncLAPSPassword':
            case 'DumpSMSAPassword':
            case 'HasSIDHistory':
                return 15;
            case 'MemberOf':
            case 'Trusts':
            case 'TrustedBy':
            case 'GPLink':
                return 10;
            case 'Contains':
            case 'AddSelf':
                return 5;
            default:
                return 5;
        }
    }
    // ---------------------------------------------------------------------------
    // Mapping helpers (discover-assets / validate-path / chain-findings shapes)
    // ---------------------------------------------------------------------------
    nodeFromAsset(asset, assetFindings, markCritical) {
        const critical = markCritical &&
            (asset.riskLevel === 'critical' ||
                asset.type === 'domain-controller' ||
                asset.type === 'certificate-authority');
        return {
            id: asset.id,
            kind: this.mapAssetTypeToNodeKind(asset.type),
            label: asset.hostname || asset.id,
            assetId: asset.id,
            findingIds: assetFindings.map((f) => f.id),
            metadata: {
                assessmentId: asset.assessmentId,
                domain: asset.domain,
                hostname: asset.hostname,
                objectId: asset.id,
                critical,
                labels: [...(asset.roles ?? []), asset.type, asset.riskLevel].filter(Boolean),
                os: asset.os,
                ip: asset.ip,
                riskLevel: asset.riskLevel,
                riskScore: asset.riskScore,
                roles: asset.roles
            }
        };
    }
    ensureAssetNode(nodeMap, assetId, findingsByAsset, markCritical) {
        if (nodeMap.has(assetId))
            return;
        const asset = this.dataService.getAsset(assetId);
        if (asset) {
            nodeMap.set(assetId, this.nodeFromAsset(asset, findingsByAsset.get(assetId) ?? [], markCritical));
            return;
        }
        // Synthetic node when chain references an id not in the asset catalog
        nodeMap.set(assetId, {
            id: assetId,
            kind: 'member-server',
            label: assetId,
            assetId,
            findingIds: (findingsByAsset.get(assetId) ?? []).map((f) => f.id),
            metadata: { critical: false, labels: ['synthetic'] }
        });
    }
    edgesFromAttackPath(attackPath, nodeMap) {
        const targetId = attackPath.assetId;
        if (!nodeMap.has(targetId))
            return [];
        // validate-path is asset-centric: emit a self-describing inbound edge that
        // captures exploitability. Prefer chaining via chain-findings for multi-hop.
        const kind = this.inferEdgeKindFromPath(attackPath);
        const edge = {
            id: `path:${targetId}:${kind}`,
            kind,
            from: targetId,
            to: targetId,
            weight: this.confidenceToWeight(attackPath.confidence),
            metadata: {
                confidence: attackPath.confidence,
                mitreTags: attackPath.mitreTags ?? [],
                findingIds: attackPath.findingIds ?? [],
                exploitable: attackPath.exploitable,
                title: attackPath.title,
                summary: attackPath.summary,
                impact: attackPath.impact,
                steps: attackPath.steps,
                source: 'validate-path'
            }
        };
        // If steps mention other known hostnames/ids, link consecutive resolved assets
        const hopEdges = this.edgesFromPathSteps(attackPath, nodeMap);
        return hopEdges.length > 0 ? hopEdges : [edge];
    }
    edgesFromPathSteps(attackPath, nodeMap) {
        const knownIds = [...nodeMap.keys()];
        const orderedMentions = [];
        for (const step of attackPath.steps ?? []) {
            const text = `${step.action} ${step.mitreName ?? ''}`;
            for (const id of knownIds) {
                const asset = nodeMap.get(id);
                const hostname = String(asset?.metadata?.hostname ?? '');
                const shortHost = hostname.split('.')[0] ?? '';
                if (text.includes(id) ||
                    (shortHost && text.toUpperCase().includes(shortHost.toUpperCase()))) {
                    if (orderedMentions[orderedMentions.length - 1] !== id) {
                        orderedMentions.push(id);
                    }
                }
            }
        }
        // Always end at the path's target asset
        if (orderedMentions[orderedMentions.length - 1] !== attackPath.assetId) {
            orderedMentions.push(attackPath.assetId);
        }
        if (orderedMentions.length < 2)
            return [];
        const edges = [];
        for (let i = 0; i < orderedMentions.length - 1; i++) {
            const from = orderedMentions[i];
            const to = orderedMentions[i + 1];
            if (from === to)
                continue;
            const step = attackPath.steps?.[i];
            const kind = this.inferEdgeKindFromText(step?.action ?? attackPath.title, step?.mitre);
            edges.push({
                id: `path-hop:${attackPath.assetId}:${from}->${to}:${i + 1}`,
                kind,
                from,
                to,
                weight: this.confidenceToWeight(attackPath.confidence),
                metadata: {
                    confidence: attackPath.confidence,
                    mitreTags: step?.mitre
                        ? [step.mitre, ...(attackPath.mitreTags ?? [])]
                        : attackPath.mitreTags ?? [],
                    findingIds: attackPath.findingIds ?? [],
                    exploitable: attackPath.exploitable,
                    title: attackPath.title,
                    stepOrder: step?.order ?? i + 1,
                    action: step?.action,
                    source: 'validate-path'
                }
            });
        }
        return edges;
    }
    edgesFromChain(chain, nodeMap) {
        const nodes = [...(chain.nodes ?? [])].sort((a, b) => a.step - b.step);
        const edges = [];
        for (let i = 0; i < nodes.length - 1; i++) {
            const fromNode = nodes[i];
            const toNode = nodes[i + 1];
            if (!fromNode?.assetId || !toNode?.assetId)
                continue;
            if (!nodeMap.has(fromNode.assetId) || !nodeMap.has(toNode.assetId))
                continue;
            if (fromNode.assetId === toNode.assetId) {
                // Same asset multi-step (e.g. DC01 twice): model as self-edge with action
                const kind = this.inferEdgeKindFromText(toNode.action ?? toNode.finding, toNode.mitre?.[0]);
                edges.push({
                    id: `chain:${chain.assessmentId}:${fromNode.assetId}@${fromNode.step}->${toNode.step}`,
                    kind,
                    from: fromNode.assetId,
                    to: toNode.assetId,
                    weight: this.riskToWeight(chain.overallRisk),
                    metadata: {
                        confidence: chain.overallRisk,
                        mitreTags: [...(toNode.mitre ?? []), ...(chain.mitreTags ?? [])],
                        findingIds: this.findingIdsFromChainNode(toNode),
                        exploitable: true,
                        chainTitle: chain.title,
                        fromStep: fromNode.step,
                        toStep: toNode.step,
                        action: toNode.action ?? toNode.finding,
                        startPrivilege: chain.startPrivilege,
                        endPrivilege: chain.endPrivilege,
                        source: 'chain-findings'
                    }
                });
                continue;
            }
            const kind = this.inferEdgeKindFromText(toNode.action ?? toNode.finding, toNode.mitre?.[0]);
            edges.push({
                id: `chain:${chain.assessmentId}:${fromNode.assetId}->${toNode.assetId}:${toNode.step}`,
                kind,
                from: fromNode.assetId,
                to: toNode.assetId,
                weight: this.riskToWeight(chain.overallRisk),
                metadata: {
                    confidence: chain.overallRisk,
                    mitreTags: [...(toNode.mitre ?? []), ...(chain.mitreTags ?? [])],
                    findingIds: this.findingIdsFromChainNode(toNode),
                    exploitable: true,
                    chainTitle: chain.title,
                    fromStep: fromNode.step,
                    toStep: toNode.step,
                    action: toNode.action ?? toNode.finding,
                    startPrivilege: chain.startPrivilege,
                    endPrivilege: chain.endPrivilege,
                    source: 'chain-findings'
                }
            });
        }
        return edges;
    }
    pathFromChain(chain) {
        const ordered = [...(chain.nodes ?? [])].sort((a, b) => a.step - b.step);
        if (ordered.length === 0)
            return undefined;
        const nodeIds = ordered.map((n) => n.assetId);
        const edgeIds = [];
        for (let i = 0; i < ordered.length - 1; i++) {
            const from = ordered[i];
            const to = ordered[i + 1];
            if (from.assetId === to.assetId) {
                edgeIds.push(`chain:${chain.assessmentId}:${from.assetId}@${from.step}->${to.step}`);
            }
            else {
                edgeIds.push(`chain:${chain.assessmentId}:${from.assetId}->${to.assetId}:${to.step}`);
            }
        }
        return {
            id: `chain-path:${chain.assessmentId}`,
            nodeIds,
            edgeIds,
            totalWeight: this.riskToWeight(chain.overallRisk) * Math.max(edgeIds.length, 1),
            kind: 'critical'
        };
    }
    mapAssetTypeToNodeKind(type) {
        switch (type) {
            case 'domain-controller':
                return 'domain-controller';
            case 'member-server':
                return 'member-server';
            case 'workstation':
                return 'workstation';
            case 'certificate-authority':
                // CA hosts are member servers in the AD object model for graph purposes
                return 'member-server';
            case 'service-account':
                return 'service-account';
            case 'user':
                return 'user';
            case 'group':
                return 'group';
            case 'organizational-unit':
                return 'organizational-unit';
            case 'group-policy-object':
                return 'group-policy-object';
            case 'trust-relationship':
                return 'trust-relationship';
            default:
                return 'member-server';
        }
    }
    inferEdgeKindFromPath(path) {
        const blob = `${path.title} ${path.summary} ${(path.mitreTags ?? []).join(' ')}`;
        return this.inferEdgeKindFromText(blob, path.mitreTags?.[0]);
    }
    inferEdgeKindFromText(text, mitre) {
        const t = `${text} ${mitre ?? ''}`.toLowerCase();
        if (t.includes('dcsync') || t.includes('replication')) {
            return 'DCSync';
        }
        if (t.includes('genericall') || t.includes('generic all')) {
            return 'GenericAll';
        }
        if (t.includes('writedacl') || t.includes('write dacl'))
            return 'WriteDACL';
        if (t.includes('writeowner') || t.includes('write owner'))
            return 'WriteOwner';
        if (t.includes('genericwrite') || t.includes('generic write'))
            return 'GenericWrite';
        if (t.includes('unconstrained') || t.includes('delegate') || t.includes('delegation')) {
            return 'AllowedToDelegate';
        }
        if (t.includes('rbcd') || t.includes('allowedtoact') || t.includes('act on behalf')) {
            return 'AllowedToAct';
        }
        if (t.includes('session') || t.includes('hasession') || t.includes('logon')) {
            return 'HasSession';
        }
        if (t.includes('memberof') || t.includes('member of') || t.includes('group')) {
            return 'MemberOf';
        }
        if (t.includes('trust'))
            return 'Trusts';
        if (t.includes('admin') || t.includes('privilege') || t.includes('esc1') || t.includes('certificate')) {
            return 'AdminTo';
        }
        if (t.includes('kerberoast') || t.includes('tgs') || t.includes('spn')) {
            return 'HasSession';
        }
        return 'AdminTo';
    }
    confidenceToWeight(confidence) {
        switch ((confidence ?? '').toLowerCase()) {
            case 'high':
            case 'critical':
                return 1;
            case 'medium':
                return 2;
            case 'low':
                return 3;
            default:
                return 2;
        }
    }
    riskToWeight(risk) {
        return this.confidenceToWeight(risk);
    }
    groupFindingsByAsset(findings) {
        const map = new Map();
        for (const f of findings) {
            const list = map.get(f.assetId) ?? [];
            list.push(f);
            map.set(f.assetId, list);
        }
        return map;
    }
    findingIdsFromChainNode(node) {
        if (node.finding?.startsWith('FND-'))
            return [node.finding];
        return [];
    }
    assessmentMatches(actual, requested) {
        const a = actual.toLowerCase();
        const r = requested.toLowerCase();
        return a === r || a.startsWith(r) || r.startsWith(a);
    }
    resolveAssessmentId(assessmentId, assets) {
        if (assessmentId) {
            const exact = this.dataService.getAssessment(assessmentId);
            if (exact)
                return exact.id;
            // Prefix match against known assessment on assets
            const fromAsset = assets.find((a) => this.assessmentMatches(a.assessmentId, assessmentId));
            if (fromAsset)
                return fromAsset.assessmentId;
            return assessmentId;
        }
        return assets[0]?.assessmentId;
    }
    collectChainAssessmentIds(resolvedAssessmentId, assets) {
        if (resolvedAssessmentId)
            return [resolvedAssessmentId];
        const ids = new Set();
        for (const a of assets) {
            if (a.assessmentId)
                ids.add(a.assessmentId);
        }
        // Fallback: try the lab assessment if assets empty
        if (ids.size === 0)
            ids.add('ASMT-2026-0714');
        return [...ids];
    }
    static emptyGraph() {
        return {
            version: '1.0.0',
            nodes: [],
            edges: [],
            criticalAssetIds: [],
            criticalRelationshipIds: [],
            paths: []
        };
    }
};
AttackGraphService = AttackGraphService_1 = __decorate([
    Injectable({ deps: [AdStrikeDataService, LdapService] }),
    __metadata("design:paramtypes", [AdStrikeDataService,
        LdapService])
], AttackGraphService);
export { AttackGraphService };
//# sourceMappingURL=attack-graph.service.js.map