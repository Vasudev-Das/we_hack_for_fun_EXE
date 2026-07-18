var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
import { Injectable } from '@nitrostack/core';
let ValidatePathService = class ValidatePathService {
    /**
     * Validates if a Domain Controller is reachable from the given assetId
     * using a BFS traversal over MemberOf, NestedGroup, and AdminTo edges.
     */
    validate(assetId, nodes, edges) {
        if (!assetId || !nodes || !edges) {
            return {
                reachable: false,
                destination: null,
                hopCount: 0,
                confidence: 0,
                path: []
            };
        }
        const startNode = nodes.find(n => n.id === assetId || n.label === assetId || n.assetId === assetId || n.metadata?.distinguishedName?.toLowerCase() === assetId.toLowerCase());
        if (!startNode) {
            return {
                reachable: false,
                destination: null,
                hopCount: 0,
                confidence: 0,
                path: []
            };
        }
        const startId = startNode.id;
        // Filter edges to only those we care about
        const validKinds = ['MemberOf', 'NestedGroup', 'AdminTo'];
        const filteredEdges = edges.filter(e => {
            const kind = e.kind || e.relationship || e.metadata?.relationship;
            return validKinds.includes(kind);
        });
        // Adjacency map
        const adjMap = new Map();
        for (const edge of filteredEdges) {
            const list = adjMap.get(edge.from) || [];
            list.push(edge);
            adjMap.set(edge.from, list);
        }
        // BFS
        const queue = [{ id: startId, pathIds: [startId] }];
        const visited = new Set([startId]);
        let dcPath = null;
        let nearestPrivileged = null;
        let nearestPrivilegedPath = [];
        // Identify target DCs
        const isDc = (node) => node.kind === 'domain-controller' || node.label?.toLowerCase().includes('dc01') || node.label?.toLowerCase().includes('dc02');
        // Identify privileged groups just in case we can't reach a DC
        const isPrivileged = (node) => {
            const lbl = node.label?.toLowerCase() || '';
            return lbl.includes('domain admins') || lbl.includes('enterprise admins') || lbl.includes('administrators');
        };
        while (queue.length > 0) {
            const { id: currId, pathIds } = queue.shift();
            const currNode = nodes.find(n => n.id === currId);
            if (currNode && isDc(currNode)) {
                dcPath = pathIds;
                break; // found the target
            }
            if (currNode && isPrivileged(currNode) && !nearestPrivileged) {
                nearestPrivileged = currId;
                nearestPrivilegedPath = pathIds;
            }
            const neighbors = adjMap.get(currId) || [];
            for (const edge of neighbors) {
                if (!visited.has(edge.to)) {
                    visited.add(edge.to);
                    queue.push({ id: edge.to, pathIds: [...pathIds, edge.to] });
                }
            }
        }
        if (dcPath) {
            const destNode = nodes.find(n => n.id === dcPath[dcPath.length - 1]);
            return {
                reachable: true,
                destination: destNode?.label || destNode?.id || null,
                hopCount: dcPath.length - 1,
                confidence: 1.0,
                path: dcPath
            };
        }
        // If unreachable, return the nearest privileged node if any
        if (nearestPrivilegedPath.length > 0) {
            const destNode = nodes.find(n => n.id === nearestPrivilegedPath[nearestPrivilegedPath.length - 1]);
            return {
                reachable: false,
                destination: destNode?.label || destNode?.id || null,
                hopCount: nearestPrivilegedPath.length - 1,
                confidence: 0.8,
                path: nearestPrivilegedPath
            };
        }
        // Completely unreachable
        return {
            reachable: false,
            destination: null,
            hopCount: 0,
            confidence: 0.0,
            path: []
        };
    }
};
ValidatePathService = __decorate([
    Injectable()
], ValidatePathService);
export { ValidatePathService };
//# sourceMappingURL=validate-path.service.js.map