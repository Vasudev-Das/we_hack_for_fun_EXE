/**
 * Attack Graph Engine — type definitions (Step 3).
 * Typed graph nodes and edges for authorized AD assessments.
 * No algorithm implementations live in this file.
 */

// =============================================================================
// Node kinds (AD object classes represented as graph vertices)
// =============================================================================

/**
 * AD object kinds represented as graph nodes.
 * Covers: Users, Groups, Computers, Service Accounts, Domain Controllers,
 * Organizational Units, Trusts, GPOs (plus member-server / workstation hosts).
 */
export type AttackGraphNodeKind =
  | 'user'
  | 'group'
  | 'computer'
  | 'service-account'
  | 'domain-controller'
  | 'member-server'
  | 'workstation'
  | 'organizational-unit'
  | 'group-policy-object'
  | 'trust-relationship';

// =============================================================================
// Shared node metadata / base node
// =============================================================================

/** Optional risk / tier metadata attached to any node. */
export interface AttackGraphNodeMetadata {
  /** Assessment id this node was observed under, e.g. ASMT-2026-0714 */
  assessmentId?: string;
  /** Domain FQDN, e.g. CORP.LOCAL */
  domain?: string;
  /** Hostname or SAM account name when applicable */
  hostname?: string;
  /** SID or other directory identifier */
  objectId?: string;
  /** Whether this node is treated as tier-0 / high-value */
  critical?: boolean;
  /** Free-form labels for visualization */
  labels?: string[];
  /** Arbitrary extra fields from validated findings */
  [key: string]: unknown;
}

/** Common fields on every graph vertex. */
export interface AttackGraphNodeBase {
  id: string;
  kind: AttackGraphNodeKind;
  /** Human-readable display name */
  label: string;
  /** Optional link back to discover-assets / findings ids */
  assetId?: string;
  findingIds?: string[];
  metadata?: AttackGraphNodeMetadata;
}

// =============================================================================
// Per-kind node property bags (directory attributes only — no algorithms)
// =============================================================================

/** User account attributes. */
export interface UserNodeProperties {
  samAccountName?: string;
  userPrincipalName?: string;
  distinguishedName?: string;
  objectSid?: string;
  enabled?: boolean;
  adminCount?: boolean;
  passwordLastSet?: string;
  lastLogon?: string;
  memberOf?: string[];
  /** Domain FQDN */
  domain?: string;
}

/** Security / distribution group attributes. */
export interface GroupNodeProperties {
  samAccountName?: string;
  distinguishedName?: string;
  objectSid?: string;
  groupType?: 'security' | 'distribution' | string;
  scope?: 'global' | 'domain-local' | 'universal' | string;
  memberCount?: number;
  isHighValue?: boolean;
  domain?: string;
}

/**
 * Computer account attributes (generic host).
 * Domain Controllers, member servers, and workstations refine this further.
 */
export interface ComputerNodeProperties {
  samAccountName?: string;
  dNSHostName?: string;
  distinguishedName?: string;
  objectSid?: string;
  operatingSystem?: string;
  operatingSystemVersion?: string;
  ipAddress?: string;
  unconstrainedDelegation?: boolean;
  constrainedDelegationTargets?: string[];
  domain?: string;
}

/** Service account (user or gMSA used as a service principal). */
export interface ServiceAccountNodeProperties extends UserNodeProperties {
  servicePrincipalNames?: string[];
  managedBy?: string;
  isGmsa?: boolean;
  isKmsa?: boolean;
}

/** Domain Controller host attributes. */
export interface DomainControllerNodeProperties extends ComputerNodeProperties {
  isGlobalCatalog?: boolean;
  isReadOnly?: boolean;
  fsmoRoles?: string[];
  site?: string;
}

/** Organizational Unit container attributes. */
export interface OrganizationalUnitNodeProperties {
  name?: string;
  distinguishedName?: string;
  description?: string;
  /** GPO GUIDs linked to this OU */
  linkedGpoIds?: string[];
  blockInheritance?: boolean;
  domain?: string;
}

/** Domain / forest trust relationship attributes. */
export interface TrustNodeProperties {
  sourceDomain?: string;
  targetDomain?: string;
  /** inbound | outbound | bidirectional */
  trustDirection?: 'inbound' | 'outbound' | 'bidirectional' | string;
  /** parent-child | cross-link | external | forest | realm | shortcut */
  trustType?: string;
  isTransitive?: boolean;
  sidFilteringEnabled?: boolean;
  /** Trust partner object id when known */
  partnerObjectId?: string;
}

/** Group Policy Object attributes. */
export interface GpoNodeProperties {
  displayName?: string;
  gpoGuid?: string;
  distinguishedName?: string;
  /** OUs / sites / domains this GPO is linked to */
  linkedTo?: string[];
  enabled?: boolean;
  /** When true, GPO may modify privileged settings (tier-0 signal) */
  highPrivilegeSettings?: boolean;
  domain?: string;
}

// =============================================================================
// Discriminated node types (one interface per AD object class)
// =============================================================================

export interface UserNode extends AttackGraphNodeBase {
  kind: 'user';
  properties?: UserNodeProperties;
}

export interface GroupNode extends AttackGraphNodeBase {
  kind: 'group';
  properties?: GroupNodeProperties;
}

/** Generic computer account (when not classified as DC / member-server / workstation). */
export interface ComputerNode extends AttackGraphNodeBase {
  kind: 'computer';
  properties?: ComputerNodeProperties;
}

export interface ServiceAccountNode extends AttackGraphNodeBase {
  kind: 'service-account';
  properties?: ServiceAccountNodeProperties;
}

export interface DomainControllerNode extends AttackGraphNodeBase {
  kind: 'domain-controller';
  properties?: DomainControllerNodeProperties;
}

export interface MemberServerNode extends AttackGraphNodeBase {
  kind: 'member-server';
  properties?: ComputerNodeProperties;
}

export interface WorkstationNode extends AttackGraphNodeBase {
  kind: 'workstation';
  properties?: ComputerNodeProperties;
}

export interface OrganizationalUnitNode extends AttackGraphNodeBase {
  kind: 'organizational-unit';
  properties?: OrganizationalUnitNodeProperties;
}

export interface TrustRelationshipNode extends AttackGraphNodeBase {
  kind: 'trust-relationship';
  properties?: TrustNodeProperties;
}

export interface GroupPolicyObjectNode extends AttackGraphNodeBase {
  kind: 'group-policy-object';
  properties?: GpoNodeProperties;
}

/**
 * Discriminated union of all graph node shapes.
 * Prefer this over the loose AttackGraphNode when full typing is available.
 */
export type TypedAttackGraphNode =
  | UserNode
  | GroupNode
  | ComputerNode
  | ServiceAccountNode
  | DomainControllerNode
  | MemberServerNode
  | WorkstationNode
  | OrganizationalUnitNode
  | TrustRelationshipNode
  | GroupPolicyObjectNode;

/**
 * Loose node shape retained for Step 1–2 compatibility and incremental builds.
 * `kind` still constrains the AD object class; `properties` is optional/open.
 */
export interface AttackGraphNode extends AttackGraphNodeBase {
  /** Optional typed property bag (shape depends on `kind`) */
  properties?:
    | UserNodeProperties
    | GroupNodeProperties
    | ComputerNodeProperties
    | ServiceAccountNodeProperties
    | DomainControllerNodeProperties
    | OrganizationalUnitNodeProperties
    | TrustNodeProperties
    | GpoNodeProperties
    | Record<string, unknown>;
}

// =============================================================================
// Edge kinds (BloodHound-style / AD ACL & structural relationships)
// =============================================================================

/**
 * Directed relationship kinds on edges.
 * Structural (MemberOf, Contains, GPLink, Trusts) and privilege/ACL edges.
 */
export type AttackGraphEdgeKind =
  | 'MemberOf'
  | 'AdminTo'
  | 'GenericAll'
  | 'GenericWrite'
  | 'WriteDACL'
  | 'WriteOwner'
  | 'Owns'
  | 'ForceChangePassword'
  | 'AllowedToDelegate'
  | 'AllowedToAct'
  | 'HasSession'
  | 'CanRDP'
  | 'CanPSRemote'
  | 'ExecuteDCOM'
  | 'SQLAdmin'
  | 'Contains'
  | 'GPLink'
  | 'TrustedBy'
  | 'Trusts'
  | 'DCSync'
  | 'GetChanges'
  | 'GetChangesAll'
  | 'AddMember'
  | 'AddSelf'
  | 'ReadLAPSPassword'
  | 'SyncLAPSPassword'
  | 'DumpSMSAPassword'
  | 'HasSIDHistory';

// =============================================================================
// Edge metadata / base edge
// =============================================================================

/** Optional edge weight / exploitability metadata. */
export interface AttackGraphEdgeMetadata {
  /** Confidence from validate-path / chain-findings (e.g. high | medium | low) */
  confidence?: string;
  /** MITRE ATT&CK technique ids when known */
  mitreTags?: string[];
  /** Finding ids that justify this edge */
  findingIds?: string[];
  /** Whether the edge is currently exploitable in the assessment */
  exploitable?: boolean;
  [key: string]: unknown;
}

/** Common fields on every directed relationship. */
export interface AttackGraphEdgeBase {
  id: string;
  kind: AttackGraphEdgeKind;
  /** Source node id */
  from: string;
  /** Target node id */
  to: string;
  /**
   * Optional traversal cost for future shortest-path work.
   * Lower = easier / more attractive for an attacker.
   * Not used by Step 3 (types only).
   */
  weight?: number;
  metadata?: AttackGraphEdgeMetadata;
}

// =============================================================================
// Per-kind edge property bags (relationship attributes only — no algorithms)
// =============================================================================

/** Group membership (principal → group). */
export interface MemberOfEdgeProperties {
  isPrimaryGroup?: boolean;
  viaNestedGroupId?: string;
}

/** Local / domain admin rights (principal → computer). */
export interface AdminToEdgeProperties {
  rightName?: string;
  localGroup?: string;
}

/** Broad AD ACL rights. */
export interface AclEdgeProperties {
  inherited?: boolean;
  accessMask?: number;
  objectTypeGuid?: string;
  inheritedObjectTypeGuid?: string;
}

/** Kerberos delegation edges. */
export interface DelegationEdgeProperties {
  unconstrained?: boolean;
  allowedToDelegateTo?: string[];
  resourceBased?: boolean;
}

/** Interactive / network logon session (computer → user). */
export interface HasSessionEdgeProperties {
  logonType?: string;
  lastSeen?: string;
}

/** Domain trust edge properties. */
export interface TrustEdgeProperties {
  trustDirection?: 'inbound' | 'outbound' | 'bidirectional' | string;
  trustType?: string;
  isTransitive?: boolean;
  sidFilteringEnabled?: boolean;
}

/** OU / container containment (parent → child). */
export interface ContainsEdgeProperties {
  containerType?: 'domain' | 'ou' | 'container' | string;
}

/** GPO link (container → GPO). */
export interface GpLinkEdgeProperties {
  enforced?: boolean;
  enabled?: boolean;
  linkOrder?: number;
}

/** DCSync-related replication rights. */
export interface DcsyncEdgeProperties {
  getChanges?: boolean;
  getChangesAll?: boolean;
  getChangesInFilteredSet?: boolean;
}

// =============================================================================
// Discriminated edge types
// =============================================================================

export interface MemberOfEdge extends AttackGraphEdgeBase {
  kind: 'MemberOf';
  properties?: MemberOfEdgeProperties;
}

export interface AdminToEdge extends AttackGraphEdgeBase {
  kind: 'AdminTo';
  properties?: AdminToEdgeProperties;
}

export interface GenericAllEdge extends AttackGraphEdgeBase {
  kind: 'GenericAll';
  properties?: AclEdgeProperties;
}

export interface GenericWriteEdge extends AttackGraphEdgeBase {
  kind: 'GenericWrite';
  properties?: AclEdgeProperties;
}

export interface WriteDaclEdge extends AttackGraphEdgeBase {
  kind: 'WriteDACL';
  properties?: AclEdgeProperties;
}

export interface WriteOwnerEdge extends AttackGraphEdgeBase {
  kind: 'WriteOwner';
  properties?: AclEdgeProperties;
}

export interface OwnsEdge extends AttackGraphEdgeBase {
  kind: 'Owns';
  properties?: AclEdgeProperties;
}

export interface ForceChangePasswordEdge extends AttackGraphEdgeBase {
  kind: 'ForceChangePassword';
  properties?: AclEdgeProperties;
}

export interface AllowedToDelegateEdge extends AttackGraphEdgeBase {
  kind: 'AllowedToDelegate';
  properties?: DelegationEdgeProperties;
}

export interface AllowedToActEdge extends AttackGraphEdgeBase {
  kind: 'AllowedToAct';
  properties?: DelegationEdgeProperties;
}

export interface HasSessionEdge extends AttackGraphEdgeBase {
  kind: 'HasSession';
  properties?: HasSessionEdgeProperties;
}

export interface CanRdpEdge extends AttackGraphEdgeBase {
  kind: 'CanRDP';
  properties?: AdminToEdgeProperties;
}

export interface CanPsRemoteEdge extends AttackGraphEdgeBase {
  kind: 'CanPSRemote';
  properties?: AdminToEdgeProperties;
}

export interface ExecuteDcomEdge extends AttackGraphEdgeBase {
  kind: 'ExecuteDCOM';
  properties?: AdminToEdgeProperties;
}

export interface SqlAdminEdge extends AttackGraphEdgeBase {
  kind: 'SQLAdmin';
  properties?: AdminToEdgeProperties;
}

export interface ContainsEdge extends AttackGraphEdgeBase {
  kind: 'Contains';
  properties?: ContainsEdgeProperties;
}

export interface GpLinkEdge extends AttackGraphEdgeBase {
  kind: 'GPLink';
  properties?: GpLinkEdgeProperties;
}

export interface TrustedByEdge extends AttackGraphEdgeBase {
  kind: 'TrustedBy';
  properties?: TrustEdgeProperties;
}

export interface TrustsEdge extends AttackGraphEdgeBase {
  kind: 'Trusts';
  properties?: TrustEdgeProperties;
}

export interface DcsyncEdge extends AttackGraphEdgeBase {
  kind: 'DCSync';
  properties?: DcsyncEdgeProperties;
}

export interface GetChangesEdge extends AttackGraphEdgeBase {
  kind: 'GetChanges';
  properties?: DcsyncEdgeProperties;
}

export interface GetChangesAllEdge extends AttackGraphEdgeBase {
  kind: 'GetChangesAll';
  properties?: DcsyncEdgeProperties;
}

export interface AddMemberEdge extends AttackGraphEdgeBase {
  kind: 'AddMember';
  properties?: AclEdgeProperties;
}

export interface AddSelfEdge extends AttackGraphEdgeBase {
  kind: 'AddSelf';
  properties?: AclEdgeProperties;
}

export interface ReadLapsPasswordEdge extends AttackGraphEdgeBase {
  kind: 'ReadLAPSPassword';
  properties?: AclEdgeProperties;
}

export interface SyncLapsPasswordEdge extends AttackGraphEdgeBase {
  kind: 'SyncLAPSPassword';
  properties?: AclEdgeProperties;
}

export interface DumpSmsaPasswordEdge extends AttackGraphEdgeBase {
  kind: 'DumpSMSAPassword';
  properties?: AclEdgeProperties;
}

export interface HasSidHistoryEdge extends AttackGraphEdgeBase {
  kind: 'HasSIDHistory';
  properties?: AclEdgeProperties;
}

/**
 * Discriminated union of all graph edge shapes.
 * Prefer this over the loose AttackGraphEdge when full typing is available.
 */
export type TypedAttackGraphEdge =
  | MemberOfEdge
  | AdminToEdge
  | GenericAllEdge
  | GenericWriteEdge
  | WriteDaclEdge
  | WriteOwnerEdge
  | OwnsEdge
  | ForceChangePasswordEdge
  | AllowedToDelegateEdge
  | AllowedToActEdge
  | HasSessionEdge
  | CanRdpEdge
  | CanPsRemoteEdge
  | ExecuteDcomEdge
  | SqlAdminEdge
  | ContainsEdge
  | GpLinkEdge
  | TrustedByEdge
  | TrustsEdge
  | DcsyncEdge
  | GetChangesEdge
  | GetChangesAllEdge
  | AddMemberEdge
  | AddSelfEdge
  | ReadLapsPasswordEdge
  | SyncLapsPasswordEdge
  | DumpSmsaPasswordEdge
  | HasSidHistoryEdge;

/**
 * Loose edge shape retained for Step 1–2 compatibility.
 */
export interface AttackGraphEdge extends AttackGraphEdgeBase {
  properties?:
    | MemberOfEdgeProperties
    | AdminToEdgeProperties
    | AclEdgeProperties
    | DelegationEdgeProperties
    | HasSessionEdgeProperties
    | TrustEdgeProperties
    | ContainsEdgeProperties
    | GpLinkEdgeProperties
    | DcsyncEdgeProperties
    | Record<string, unknown>;
}

// =============================================================================
// Graph container / path placeholders (no algorithms)
// =============================================================================

/** Container returned by the future security://attack-graph resource. */
export interface AttackGraph {
  /** Schema / payload version for clients and widgets */
  version: string;
  /** Assessment scope this graph was built for */
  assessmentId?: string;
  domain?: string;
  generatedAt?: string;
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  /** Node ids flagged as critical assets (populated in later steps) */
  criticalAssetIds?: string[];
  /** Edge ids flagged as critical relationships (populated in later steps) */
  criticalRelationshipIds?: string[];
  /** Reserved for shortest / multi-path results in later steps */
  paths?: AttackGraphPath[];
  validatedPaths?: any[];
  validatedPathCount?: number;
  exploitablePathCount?: number;
}

/** Placeholder path shape for later algorithm steps — no computation here. */
export interface AttackGraphPath {
  id: string;
  /** Ordered node ids from entry to target */
  nodeIds: string[];
  /** Ordered edge ids along the path */
  edgeIds: string[];
  /** Optional aggregate cost when algorithms land */
  totalWeight?: number;
  /** e.g. shortest | alternate */
  kind?: 'shortest' | 'alternate' | 'critical';
}

/** Options for graph build (construction logic lives in the service, not here). */
export interface BuildAttackGraphOptions {
  assessmentId?: string;
  scope?: string;
  /** When true, later steps may mark tier-0 nodes as critical */
  markCriticalAssets?: boolean;
  /** When true (default), run identifyCriticalRelationships after build */
  markCriticalRelationships?: boolean;
}

/** Options for shortest / all-paths queries over the in-memory graph. */
export interface PathQueryOptions {
  /** Source node id (asset id) */
  sourceId: string;
  /** Target node id (asset id) */
  targetId: string;
  /** Max hops to explore (default 12) */
  maxDepth?: number;
  /** Cap on paths returned by findAllPaths (default 50) */
  maxPaths?: number;
  /** When true, only traverse edges with metadata.exploitable !== false */
  exploitableOnly?: boolean;
}

/** Ranked critical asset from identifyCriticalAssets(). */
export interface CriticalAssetResult {
  nodeId: string;
  score: number;
  reasons: string[];
  /** Linked finding ids from the node / reused findings */
  findingIds?: string[];
}

/** Ranked critical relationship from identifyCriticalRelationships(). */
export interface CriticalRelationshipResult {
  edgeId: string;
  score: number;
  reasons: string[];
  from: string;
  to: string;
  kind: AttackGraphEdgeKind;
  findingIds?: string[];
}
