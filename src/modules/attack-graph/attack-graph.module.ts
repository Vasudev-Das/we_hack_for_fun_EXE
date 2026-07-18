import { Module } from '@nitrostack/core';
import { AssessModule } from '../assess/assess.module.js';
import { AttackGraphService } from './attack-graph.service.js';
import { AttackGraphResources } from './attack-graph.resources.js';
import { GraphNodeFactory } from './graph-node.factory.js';
import { GraphBuilderService } from './graph-builder.service.js';
import { LdapModule } from '../ldap/ldap.module.js';

/**
 * Attack Graph Engine module.
 *
 * Provider registration order matters for DI resolution:
 *   1. GraphNodeFactory       — no deps; must be first
 *   2. AttackGraphService     — depends on AdStrikeDataService (from AssessModule)
 *   3. GraphBuilderService    — depends on AdStrikeDataService + AttackGraphService
 *                               + GraphNodeFactory
 *   4. AttackGraphResources   — depends on AttackGraphService
 *
 * Exports:
 *   - AttackGraphService    — for OrchestrateModule path queries
 *   - GraphBuilderService   — for OrchestrateModule enriched-graph builds
 *
 * GraphNodeFactory is intentionally NOT exported: it is an internal factory
 * whose methods are only called by GraphBuilderService.
 */
@Module({
  name: 'attack-graph',
  description:
    'Privilege-escalation attack graph engine (nodes, edges, paths) for authorized AD assessments',
  imports: [AssessModule, LdapModule],
  controllers: [AttackGraphResources],
  providers: [
    GraphNodeFactory,
    AttackGraphService,
    GraphBuilderService,
    AttackGraphResources
  ],
  exports: [AttackGraphService, GraphBuilderService]
})
export class AttackGraphModule {}
