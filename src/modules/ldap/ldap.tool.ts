import { ToolDecorator as Tool, Injectable, ExecutionContext, z } from '@nitrostack/core';
import { LdapService } from './ldap.service.js';

@Injectable({ deps: [LdapService] })
export class LdapTool {
  constructor(private readonly ldapService: LdapService) {}

  @Tool({
    name: 'enumerate_users',
    description: 'Enumerate all user accounts in the Active Directory domain scoped in the environment config.',
    inputSchema: z.object({})
  })
  async enumerateUsers(input: Record<string, never>, ctx: ExecutionContext) {
    ctx.logger.info('Enumerating Active Directory users via LDAP');
    return this.ldapService.enumerateUsers();
  }

  @Tool({
    name: 'enumerate_groups',
    description: 'Enumerate all security and distribution groups in the Active Directory domain scoped in the environment config.',
    inputSchema: z.object({})
  })
  async enumerateGroups(input: Record<string, never>, ctx: ExecutionContext) {
    ctx.logger.info('Enumerating Active Directory groups via LDAP');
    return this.ldapService.enumerateGroups();
  }

  @Tool({
    name: 'enumerate_computers',
    description: 'Enumerate all computer accounts in the Active Directory domain scoped in the environment config.',
    inputSchema: z.object({})
  })
  async enumerateComputers(input: Record<string, never>, ctx: ExecutionContext) {
    ctx.logger.info('Enumerating Active Directory computers via LDAP');
    return this.ldapService.enumerateComputers();
  }
}
