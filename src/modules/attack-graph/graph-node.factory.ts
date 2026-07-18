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

import { Injectable } from '@nitrostack/core';
import type {
  // Node types
  UserNode,
  GroupNode,
  ComputerNode,
  DomainControllerNode,
  MemberServerNode,
  WorkstationNode,
  TrustRelationshipNode,
  ServiceAccountNode,
  // Edge types
  MemberOfEdge,
  AdminToEdge,
  AllowedToDelegateEdge,
  AllowedToActEdge,
  GenericAllEdge,
  WriteDaclEdge,
  WriteOwnerEdge,
  GenericWriteEdge,
  ForceChangePasswordEdge,
  HasSessionEdge,
  DcsyncEdge,
  GetChangesAllEdge,
  AddMemberEdge,
  TrustsEdge,
  TrustedByEdge,
  // Property types
  UserNodeProperties,
  GroupNodeProperties,
  ComputerNodeProperties,
  DomainControllerNodeProperties,
  TrustNodeProperties,
  ServiceAccountNodeProperties,
  AdminToEdgeProperties,
  DelegationEdgeProperties,
  AclEdgeProperties,
  HasSessionEdgeProperties,
  TrustEdgeProperties,
  DcsyncEdgeProperties,
  MemberOfEdgeProperties
} from './attack-graph.types.js';

// =============================================================================
// Helper — deterministic id generator
// =============================================================================

/**
 * Produce a stable, human-readable node/edge id from its kind and a key.
 * Normalises to lowercase, replaces spaces/@ with hyphens, strips unsafe chars.
 */
function nodeId(kind: string, key: string): string {
  const safe = key.toLowerCase().replace(/[@\s\\/.]/g, '-').replace(/[^a-z0-9-_]/g, '');
  return `${kind}:${safe}`;
}

function edgeId(kind: string, from: string, to: string, qualifier?: string): string {
  const q = qualifier ? `:${qualifier}` : '';
  return `edge:${kind.toLowerCase()}:${from}->${to}${q}`;
}

// =============================================================================
// Node builder parameter types (plain objects, not domain types)
// =============================================================================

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

// =============================================================================
// Edge builder parameter types
// =============================================================================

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
  kind:
    | 'GenericAll'
    | 'GenericWrite'
    | 'WriteDACL'
    | 'WriteOwner'
    | 'Owns'
    | 'ForceChangePassword'
    | 'AddMember'
    | 'AddSelf'
    | 'ReadLAPSPassword'
    | 'SyncLAPSPassword'
    | 'DumpSMSAPassword'
    | 'HasSIDHistory';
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

// =============================================================================
// Factory
// =============================================================================

@Injectable()
export class GraphNodeFactory {

  // ===========================================================================
  // Node builders
  // ===========================================================================

  /**
   * Build a User node.
   * Represents any AD user account: standard domain users, admin accounts,
   * service accounts discovered as user objects. For gMSA/sMSA see buildServiceAccountNode.
   */
  buildUserNode(params: BuildUserNodeParams): UserNode {
    const id = nodeId('user', `${params.samAccountName}@${params.domain}`);
    return {
      id,
      kind: 'user',
      label: `${params.samAccountName}@${params.domain}`,
      findingIds: params.findingIds ?? [],
      metadata: {
        assessmentId: params.assessmentId,
        domain: params.domain,
        hostname: params.samAccountName,
        critical: params.critical ?? false,
        labels: ['user', params.domain]
      },
      properties: {
        samAccountName: params.samAccountName,
        domain: params.domain,
        adminCount: params.critical ?? false,
        ...params.properties
      }
    };
  }

  /**
   * Build a Group node.
   * Represents any AD security or distribution group. Use isHighValue for
   * privileged groups (Domain Admins, Enterprise Admins, Schema Admins, etc.).
   */
  buildGroupNode(params: BuildGroupNodeParams): GroupNode {
    const id = nodeId('group', `${params.samAccountName}@${params.domain}`);
    const isHighValue =
      params.isHighValue ??
      /domain admins|enterprise admins|schema admins|administrators|backup operators|account operators/i.test(
        params.samAccountName
      );
    return {
      id,
      kind: 'group',
      label: `${params.samAccountName}@${params.domain}`,
      findingIds: params.findingIds ?? [],
      metadata: {
        assessmentId: params.assessmentId,
        domain: params.domain,
        critical: isHighValue,
        labels: ['group', isHighValue ? 'high-value-group' : 'group', params.domain]
      },
      properties: {
        samAccountName: params.samAccountName,
        domain: params.domain,
        isHighValue,
        groupType: 'security',
        ...params.properties
      }
    };
  }

  /**
   * Build a Computer node (generic, member-server, or workstation).
   * For Domain Controllers use buildDomainControllerNode.
   */
  buildComputerNode(params: BuildComputerNodeParams): ComputerNode | MemberServerNode | WorkstationNode {
    const kind = params.kind ?? 'computer';
    const id = nodeId(kind, params.hostname);
    return {
      id,
      kind,
      label: params.hostname,
      findingIds: params.findingIds ?? [],
      metadata: {
        assessmentId: params.assessmentId,
        domain: params.domain,
        hostname: params.hostname,
        critical: params.critical ?? false,
        labels: [kind, params.domain]
      },
      properties: {
        dNSHostName: params.hostname,
        domain: params.domain,
        ...params.properties
      }
    } as ComputerNode | MemberServerNode | WorkstationNode;
  }

  /**
   * Build a DomainController node.
   * Domain Controllers are always treated as tier-0 regardless of the
   * critical flag. FSMO roles, GC status, and site membership are
   * preserved in properties for graph consumers.
   */
  buildDomainControllerNode(params: BuildDomainControllerNodeParams): DomainControllerNode {
    const id = nodeId('domain-controller', params.hostname);
    return {
      id,
      kind: 'domain-controller',
      label: params.hostname,
      findingIds: params.findingIds ?? [],
      metadata: {
        assessmentId: params.assessmentId,
        domain: params.domain,
        hostname: params.hostname,
        // DCs are always tier-0
        critical: true,
        labels: ['domain-controller', 'tier-0', params.domain]
      },
      properties: {
        dNSHostName: params.hostname,
        domain: params.domain,
        ...params.properties
      }
    };
  }

  /**
   * Build a ServiceAccount node.
   * Represents AD user objects configured as service principals (SPNs).
   * Kerberoastable accounts, gMSA, and sMSA all use this kind.
   */
  buildServiceAccountNode(params: BuildServiceAccountNodeParams): ServiceAccountNode {
    const id = nodeId('service-account', `${params.samAccountName}@${params.domain}`);
    return {
      id,
      kind: 'service-account',
      label: `${params.samAccountName}@${params.domain}`,
      findingIds: params.findingIds ?? [],
      metadata: {
        assessmentId: params.assessmentId,
        domain: params.domain,
        hostname: params.samAccountName,
        critical: params.critical ?? false,
        labels: ['service-account', params.domain]
      },
      properties: {
        samAccountName: params.samAccountName,
        domain: params.domain,
        ...params.properties
      }
    };
  }

  /**
   * Build a TrustRelationship node.
   * Represents an inter-domain or inter-forest trust. Separate nodes are
   * created for each trust; Trusts/TrustedBy edges then link the domain nodes.
   */
  buildTrustNode(params: BuildTrustNodeParams): TrustRelationshipNode {
    const id = nodeId('trust', `${params.sourceDomain}->${params.targetDomain}`);
    return {
      id,
      kind: 'trust-relationship',
      label: `Trust: ${params.sourceDomain} → ${params.targetDomain}`,
      findingIds: params.findingIds ?? [],
      metadata: {
        assessmentId: params.assessmentId,
        domain: params.sourceDomain,
        critical: false,
        labels: ['trust-relationship', params.sourceDomain, params.targetDomain]
      },
      properties: {
        sourceDomain: params.sourceDomain,
        targetDomain: params.targetDomain,
        ...params.properties
      }
    };
  }

  // ===========================================================================
  // Edge builders — 5 categories
  // ===========================================================================

  // ---------------------------------------------------------------------------
  // 1. Membership edges (MemberOf)
  // ---------------------------------------------------------------------------

  /**
   * Build a MemberOf edge (principal → group).
   * Represents group membership: user, computer, or service account
   * belonging to a security group.
   */
  buildMembershipEdge(params: BuildMembershipEdgeParams): MemberOfEdge {
    const id = edgeId('MemberOf', params.principalId, params.groupId);
    return {
      id,
      kind: 'MemberOf',
      from: params.principalId,
      to: params.groupId,
      weight: params.weight ?? 1,
      metadata: {
        findingIds: params.findingIds ?? [],
        exploitable: false
      },
      properties: {
        ...params.properties
      }
    };
  }

  // ---------------------------------------------------------------------------
  // 2. Administrative rights edges (AdminTo, CanRDP, CanPSRemote, etc.)
  // ---------------------------------------------------------------------------

  /**
   * Build an administrative rights edge (principal → computer).
   * Covers local admin (AdminTo), Remote Desktop (CanRDP),
   * PSRemote (CanPSRemote), DCOM (ExecuteDCOM), and SQL admin (SQLAdmin).
   */
  buildAdminEdge(params: BuildAdminEdgeParams): AdminToEdge {
    const kind = params.kind ?? 'AdminTo';
    const id = edgeId(kind, params.principalId, params.targetId);
    return {
      id,
      kind: 'AdminTo',
      from: params.principalId,
      to: params.targetId,
      weight: params.weight ?? 1,
      metadata: {
        findingIds: params.findingIds ?? [],
        exploitable: true
      },
      properties: {
        rightName: kind,
        ...params.properties
      }
    };
  }

  // ---------------------------------------------------------------------------
  // 3. Delegation edges (AllowedToDelegate, AllowedToAct)
  // ---------------------------------------------------------------------------

  /**
   * Build a Kerberos delegation edge.
   * AllowedToDelegate = constrained / unconstrained Kerberos delegation.
   * AllowedToAct      = resource-based constrained delegation (RBCD).
   * Both are high-impact because they allow impersonating other principals.
   */
  buildDelegationEdge(params: BuildDelegationEdgeParams): AllowedToDelegateEdge | AllowedToActEdge {
    const id = edgeId(params.kind, params.principalId, params.targetId);
    return {
      id,
      kind: params.kind,
      from: params.principalId,
      to: params.targetId,
      weight: params.weight ?? 1,
      metadata: {
        confidence: params.exploitable ? 'high' : 'medium',
        mitreTags: params.mitreTags ?? [],
        findingIds: params.findingIds ?? [],
        exploitable: params.exploitable ?? true
      },
      properties: {
        unconstrained: params.kind === 'AllowedToDelegate' && !params.properties?.resourceBased,
        resourceBased: params.kind === 'AllowedToAct',
        ...params.properties
      }
    } as AllowedToDelegateEdge | AllowedToActEdge;
  }

  // ---------------------------------------------------------------------------
  // 4. ACL abuse edges (GenericAll, WriteDACL, WriteOwner, etc.)
  // ---------------------------------------------------------------------------

  /**
   * Build an ACL-abuse edge.
   * Covers the full BloodHound-style ACL edge vocabulary:
   *   GenericAll, GenericWrite, WriteDACL, WriteOwner, Owns,
   *   ForceChangePassword, AddMember, AddSelf, ReadLAPSPassword,
   *   SyncLAPSPassword, DumpSMSAPassword, HasSIDHistory.
   * Returns the correct discriminated edge type for the requested kind.
   */
  buildAclAbuseEdge(params: BuildAclAbuseEdgeParams):
    | GenericAllEdge
    | WriteDaclEdge
    | WriteOwnerEdge
    | GenericWriteEdge
    | ForceChangePasswordEdge
    | AddMemberEdge {
    const id = edgeId(params.kind, params.principalId, params.targetId);
    const base = {
      id,
      kind: params.kind,
      from: params.principalId,
      to: params.targetId,
      weight: params.weight ?? 2,
      metadata: {
        confidence: params.confidence ?? 'high',
        mitreTags: params.mitreTags ?? [],
        findingIds: params.findingIds ?? [],
        exploitable: params.exploitable ?? true
      },
      properties: {
        inherited: params.properties?.inherited ?? false,
        accessMask: params.properties?.accessMask,
        objectTypeGuid: params.properties?.objectTypeGuid,
        inheritedObjectTypeGuid: params.properties?.inheritedObjectTypeGuid
      } satisfies AclEdgeProperties
    };
    // Return with the correct discriminant for TypeScript consumers.
    return base as unknown as GenericAllEdge;
  }

  // ---------------------------------------------------------------------------
  // 5. Session edges (HasSession) and attack-path edges (DCSync, etc.)
  // ---------------------------------------------------------------------------

  /**
   * Build a HasSession edge (computer → user).
   * Represents an interactive, network, or cached logon session on a host.
   * High-value when a privileged account has a session on a compromised host.
   */
  buildSessionEdge(params: BuildSessionEdgeParams): HasSessionEdge {
    const id = edgeId('HasSession', params.computerId, params.userId);
    return {
      id,
      kind: 'HasSession',
      from: params.computerId,
      to: params.userId,
      weight: params.weight ?? 1,
      metadata: {
        findingIds: params.findingIds ?? [],
        exploitable: true
      },
      properties: {
        ...params.properties
      }
    };
  }

  /**
   * Build an attack-path edge.
   * Represents relationships derived directly from validated attack paths:
   * DCSync replication rights, GetChangesAll, AdminTo escalations,
   * and delegation-based pivots. These edges are always marked exploitable.
   */
  buildAttackPathEdge(
    params: BuildAttackPathEdgeParams
  ): DcsyncEdge | GetChangesAllEdge | AdminToEdge {
    const id = edgeId(
      params.kind,
      params.fromId,
      params.toId,
      params.stepOrder !== undefined ? String(params.stepOrder) : undefined
    );
    const base = {
      id,
      kind: params.kind,
      from: params.fromId,
      to: params.toId,
      weight: params.weight ?? this.confidenceToWeight(params.confidence),
      metadata: {
        confidence: params.confidence ?? 'high',
        mitreTags: params.mitreTags ?? [],
        findingIds: params.findingIds ?? [],
        exploitable: params.exploitable ?? true,
        stepOrder: params.stepOrder,
        action: params.action,
        source: 'attack-path'
      }
    };

    if (params.kind === 'DCSync') {
      return {
        ...base,
        kind: 'DCSync',
        properties: { getChanges: true, getChangesAll: true } satisfies import('./attack-graph.types.js').DcsyncEdgeProperties
      } as DcsyncEdge;
    }
    if (params.kind === 'GetChangesAll') {
      return {
        ...base,
        kind: 'GetChangesAll',
        properties: { getChangesAll: true } satisfies import('./attack-graph.types.js').DcsyncEdgeProperties
      } as GetChangesAllEdge;
    }
    // Default: AdminTo
    return {
      ...base,
      kind: 'AdminTo',
      properties: { rightName: params.action ?? params.kind } satisfies AdminToEdgeProperties
    } as AdminToEdge;
  }

  /**
   * Build Trusts / TrustedBy edge pair for an inter-domain trust.
   * Returns both directions so callers add them independently.
   */
  buildTrustEdges(params: BuildTrustEdgeParams): { trusts: TrustsEdge; trustedBy: TrustedByEdge } {
    const baseProps: TrustEdgeProperties = {
      trustDirection: params.direction,
      trustType: params.properties?.trustType,
      isTransitive: params.properties?.isTransitive ?? false,
      sidFilteringEnabled: params.properties?.sidFilteringEnabled ?? true,
      ...params.properties
    };

    const trusts: TrustsEdge = {
      id: edgeId('Trusts', params.sourceDomainId, params.targetDomainId),
      kind: 'Trusts',
      from: params.sourceDomainId,
      to: params.targetDomainId,
      weight: params.weight ?? 2,
      metadata: {
        findingIds: params.findingIds ?? [],
        exploitable: !(params.properties?.sidFilteringEnabled ?? true)
      },
      properties: baseProps
    };

    const trustedBy: TrustedByEdge = {
      id: edgeId('TrustedBy', params.targetDomainId, params.sourceDomainId),
      kind: 'TrustedBy',
      from: params.targetDomainId,
      to: params.sourceDomainId,
      weight: params.weight ?? 2,
      metadata: {
        findingIds: params.findingIds ?? [],
        exploitable: false
      },
      properties: baseProps
    };

    return { trusts, trustedBy };
  }

  // ===========================================================================
  // Utility
  // ===========================================================================

  /** Convert a confidence string to a numeric edge weight. */
  private confidenceToWeight(confidence?: string): number {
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
}
