/**
 * GraphNodeFactory — ADStrike
 *
 * A pure, stateless factory that produces correctly typed AttackGraph nodes
 * and edges. It has zero data-access dependencies and zero algorithm logic.
 *
 * Design principles:
 *   - One method per node kind (buildUserNode, buildGroupNode, ...).
 *   - One method per edge category (buildMembershipEdge, buildAdminEdge, ...).
 *   - Every produced object is a discriminated TypedAttackGraphNode or
 *     TypedAttackGraphEdge that satisfies the attack-graph.types.ts schema.
 *   - IDs are deterministic (based on content) so duplicate calls are idempotent.
 *   - Visualization independence: no rendering hints, no framework bindings,
 *     no serialization format assumptions are baked into the output.
 *
 * Callers (GraphBuilderService) assemble collections of these objects and
 * hand the assembled graph to AttackGraphService for algorithms and resources.
 */
import type { UserNode, GroupNode, ComputerNode, DomainControllerNode, MemberServerNode, WorkstationNode, TrustRelationshipNode, ServiceAccountNode, MemberOfEdge, AdminToEdge, AllowedToDelegateEdge, AllowedToActEdge, GenericAllEdge, WriteDaclEdge, WriteOwnerEdge, GenericWriteEdge, ForceChangePasswordEdge, HasSessionEdge, DcsyncEdge, GetChangesAllEdge, AddMemberEdge, TrustsEdge, TrustedByEdge, UserNodeProperties, GroupNodeProperties, ComputerNodeProperties, DomainControllerNodeProperties, TrustNodeProperties, ServiceAccountNodeProperties, AdminToEdgeProperties, DelegationEdgeProperties, AclEdgeProperties, HasSessionEdgeProperties, TrustEdgeProperties, MemberOfEdgeProperties } from './attack-graph.types.js';
export interface BuildUserNodeParams {
    samAccountName: string;
    domain: string;
    assessmentId?: string;
    properties?: Partial<UserNodeProperties>;
    findingIds?: string[];
    /** Treat this account as tier-0 / high-value. Default false. */
    critical?: boolean;
}
export interface BuildGroupNodeParams {
    samAccountName: string;
    domain: string;
    assessmentId?: string;
    properties?: Partial<GroupNodeProperties>;
    findingIds?: string[];
    isHighValue?: boolean;
}
export interface BuildComputerNodeParams {
    hostname: string;
    domain: string;
    assessmentId?: string;
    /** Generic computer when not classified as DC / member-server / workstation. */
    kind?: 'computer' | 'member-server' | 'workstation';
    properties?: Partial<ComputerNodeProperties>;
    findingIds?: string[];
    critical?: boolean;
}
export interface BuildDomainControllerNodeParams {
    hostname: string;
    domain: string;
    assessmentId?: string;
    properties?: Partial<DomainControllerNodeProperties>;
    findingIds?: string[];
    /** DCs are always treated as tier-0. */
    critical?: boolean;
}
export interface BuildServiceAccountNodeParams {
    samAccountName: string;
    domain: string;
    assessmentId?: string;
    properties?: Partial<ServiceAccountNodeProperties>;
    findingIds?: string[];
    critical?: boolean;
}
export interface BuildTrustNodeParams {
    sourceDomain: string;
    targetDomain: string;
    assessmentId?: string;
    properties?: Partial<TrustNodeProperties>;
    findingIds?: string[];
}
export interface BuildMembershipEdgeParams {
    principalId: string;
    groupId: string;
    properties?: Partial<MemberOfEdgeProperties>;
    findingIds?: string[];
    weight?: number;
}
export interface BuildAdminEdgeParams {
    principalId: string;
    targetId: string;
    kind?: 'AdminTo' | 'CanRDP' | 'CanPSRemote' | 'ExecuteDCOM' | 'SQLAdmin';
    properties?: Partial<AdminToEdgeProperties>;
    findingIds?: string[];
    weight?: number;
}
export interface BuildDelegationEdgeParams {
    principalId: string;
    targetId: string;
    kind: 'AllowedToDelegate' | 'AllowedToAct';
    properties?: Partial<DelegationEdgeProperties>;
    findingIds?: string[];
    mitreTags?: string[];
    weight?: number;
    exploitable?: boolean;
}
export interface BuildAclAbuseEdgeParams {
    principalId: string;
    targetId: string;
    kind: 'GenericAll' | 'GenericWrite' | 'WriteDACL' | 'WriteOwner' | 'Owns' | 'ForceChangePassword' | 'AddMember' | 'AddSelf' | 'ReadLAPSPassword' | 'SyncLAPSPassword' | 'DumpSMSAPassword' | 'HasSIDHistory';
    properties?: Partial<AclEdgeProperties>;
    findingIds?: string[];
    mitreTags?: string[];
    weight?: number;
    exploitable?: boolean;
    confidence?: string;
}
export interface BuildSessionEdgeParams {
    /** Computer node id that holds the session. */
    computerId: string;
    /** User/service-account node id that has logged on. */
    userId: string;
    properties?: Partial<HasSessionEdgeProperties>;
    findingIds?: string[];
    weight?: number;
}
export interface BuildAttackPathEdgeParams {
    fromId: string;
    toId: string;
    /** Mapped edge kind inferred from the attack path. */
    kind: 'DCSync' | 'GetChanges' | 'GetChangesAll' | 'AdminTo' | 'AllowedToDelegate';
    findingIds?: string[];
    mitreTags?: string[];
    confidence?: string;
    exploitable?: boolean;
    stepOrder?: number;
    action?: string;
    weight?: number;
}
export interface BuildTrustEdgeParams {
    sourceDomainId: string;
    targetDomainId: string;
    direction: 'inbound' | 'outbound' | 'bidirectional';
    properties?: Partial<TrustEdgeProperties>;
    findingIds?: string[];
    weight?: number;
}
export declare class GraphNodeFactory {
    /**
     * Build a User node.
     * Represents any AD user account: standard domain users, admin accounts,
     * service accounts discovered as user objects. For gMSA/sMSA see buildServiceAccountNode.
     */
    buildUserNode(params: BuildUserNodeParams): UserNode;
    /**
     * Build a Group node.
     * Represents any AD security or distribution group. Use isHighValue for
     * privileged groups (Domain Admins, Enterprise Admins, Schema Admins, etc.).
     */
    buildGroupNode(params: BuildGroupNodeParams): GroupNode;
    /**
     * Build a Computer node (generic, member-server, or workstation).
     * For Domain Controllers use buildDomainControllerNode.
     */
    buildComputerNode(params: BuildComputerNodeParams): ComputerNode | MemberServerNode | WorkstationNode;
    /**
     * Build a DomainController node.
     * Domain Controllers are always treated as tier-0 regardless of the
     * critical flag. FSMO roles, GC status, and site membership are
     * preserved in properties for graph consumers.
     */
    buildDomainControllerNode(params: BuildDomainControllerNodeParams): DomainControllerNode;
    /**
     * Build a ServiceAccount node.
     * Represents AD user objects configured as service principals (SPNs).
     * Kerberoastable accounts, gMSA, and sMSA all use this kind.
     */
    buildServiceAccountNode(params: BuildServiceAccountNodeParams): ServiceAccountNode;
    /**
     * Build a TrustRelationship node.
     * Represents an inter-domain or inter-forest trust. Separate nodes are
     * created for each trust; Trusts/TrustedBy edges then link the domain nodes.
     */
    buildTrustNode(params: BuildTrustNodeParams): TrustRelationshipNode;
    /**
     * Build a MemberOf edge (principal → group).
     * Represents group membership: user, computer, or service account
     * belonging to a security group.
     */
    buildMembershipEdge(params: BuildMembershipEdgeParams): MemberOfEdge;
    /**
     * Build an administrative rights edge (principal → computer).
     * Covers local admin (AdminTo), Remote Desktop (CanRDP),
     * PSRemote (CanPSRemote), DCOM (ExecuteDCOM), and SQL admin (SQLAdmin).
     */
    buildAdminEdge(params: BuildAdminEdgeParams): AdminToEdge;
    /**
     * Build a Kerberos delegation edge.
     * AllowedToDelegate = constrained / unconstrained Kerberos delegation.
     * AllowedToAct      = resource-based constrained delegation (RBCD).
     * Both are high-impact because they allow impersonating other principals.
     */
    buildDelegationEdge(params: BuildDelegationEdgeParams): AllowedToDelegateEdge | AllowedToActEdge;
    /**
     * Build an ACL-abuse edge.
     * Covers the full BloodHound-style ACL edge vocabulary:
     *   GenericAll, GenericWrite, WriteDACL, WriteOwner, Owns,
     *   ForceChangePassword, AddMember, AddSelf, ReadLAPSPassword,
     *   SyncLAPSPassword, DumpSMSAPassword, HasSIDHistory.
     * Returns the correct discriminated edge type for the requested kind.
     */
    buildAclAbuseEdge(params: BuildAclAbuseEdgeParams): GenericAllEdge | WriteDaclEdge | WriteOwnerEdge | GenericWriteEdge | ForceChangePasswordEdge | AddMemberEdge;
    /**
     * Build a HasSession edge (computer → user).
     * Represents an interactive, network, or cached logon session on a host.
     * High-value when a privileged account has a session on a compromised host.
     */
    buildSessionEdge(params: BuildSessionEdgeParams): HasSessionEdge;
    /**
     * Build an attack-path edge.
     * Represents relationships derived directly from validated attack paths:
     * DCSync replication rights, GetChangesAll, AdminTo escalations,
     * and delegation-based pivots. These edges are always marked exploitable.
     */
    buildAttackPathEdge(params: BuildAttackPathEdgeParams): DcsyncEdge | GetChangesAllEdge | AdminToEdge;
    /**
     * Build Trusts / TrustedBy edge pair for an inter-domain trust.
     * Returns both directions so callers add them independently.
     */
    buildTrustEdges(params: BuildTrustEdgeParams): {
        trusts: TrustsEdge;
        trustedBy: TrustedByEdge;
    };
    /** Convert a confidence string to a numeric edge weight. */
    private confidenceToWeight;
}
//# sourceMappingURL=graph-node.factory.d.ts.map