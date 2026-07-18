import { ExecutionContext } from '@nitrostack/core';
import { LdapService } from './ldap.service.js';
export declare class LdapTool {
    private readonly ldapService;
    constructor(ldapService: LdapService);
    enumerateUsers(input: Record<string, never>, ctx: ExecutionContext): Promise<Record<string, any>[]>;
    enumerateGroups(input: Record<string, never>, ctx: ExecutionContext): Promise<Record<string, any>[]>;
    enumerateComputers(input: Record<string, never>, ctx: ExecutionContext): Promise<Record<string, any>[]>;
}
//# sourceMappingURL=ldap.tool.d.ts.map