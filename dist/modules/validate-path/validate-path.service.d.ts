export interface ValidatePathResult {
    reachable: boolean;
    destination: string | null;
    hopCount: number;
    confidence: number;
    path: string[];
}
export declare class ValidatePathService {
    /**
     * Validates if a Domain Controller is reachable from the given assetId
     * using a BFS traversal over MemberOf, NestedGroup, and AdminTo edges.
     */
    validate(assetId: string, nodes: any[], edges: any[]): ValidatePathResult;
}
//# sourceMappingURL=validate-path.service.d.ts.map