var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
var __metadata = (this && this.__metadata) || function (k, v) {
    if (typeof Reflect === "object" && typeof Reflect.metadata === "function") return Reflect.metadata(k, v);
};
import { ToolDecorator as Tool, Injectable, z } from '@nitrostack/core';
import { LdapService } from './ldap.service.js';
let LdapTool = class LdapTool {
    ldapService;
    constructor(ldapService) {
        this.ldapService = ldapService;
    }
    async enumerateUsers(input, ctx) {
        ctx.logger.info('Enumerating Active Directory users via LDAP');
        return this.ldapService.enumerateUsers();
    }
    async enumerateGroups(input, ctx) {
        ctx.logger.info('Enumerating Active Directory groups via LDAP');
        return this.ldapService.enumerateGroups();
    }
    async enumerateComputers(input, ctx) {
        ctx.logger.info('Enumerating Active Directory computers via LDAP');
        return this.ldapService.enumerateComputers();
    }
};
__decorate([
    Tool({
        name: 'enumerate_users',
        description: 'Enumerate all user accounts in the Active Directory domain scoped in the environment config.',
        inputSchema: z.object({})
    }),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [Object, Object]),
    __metadata("design:returntype", Promise)
], LdapTool.prototype, "enumerateUsers", null);
__decorate([
    Tool({
        name: 'enumerate_groups',
        description: 'Enumerate all security and distribution groups in the Active Directory domain scoped in the environment config.',
        inputSchema: z.object({})
    }),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [Object, Object]),
    __metadata("design:returntype", Promise)
], LdapTool.prototype, "enumerateGroups", null);
__decorate([
    Tool({
        name: 'enumerate_computers',
        description: 'Enumerate all computer accounts in the Active Directory domain scoped in the environment config.',
        inputSchema: z.object({})
    }),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [Object, Object]),
    __metadata("design:returntype", Promise)
], LdapTool.prototype, "enumerateComputers", null);
LdapTool = __decorate([
    Injectable({ deps: [LdapService] }),
    __metadata("design:paramtypes", [LdapService])
], LdapTool);
export { LdapTool };
//# sourceMappingURL=ldap.tool.js.map