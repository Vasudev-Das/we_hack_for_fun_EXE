import { Module } from '@nitrostack/core';
import { LdapService } from './ldap.service.js';
import { LdapTool } from './ldap.tool.js';

@Module({
  name: 'ldap',
  description: 'Active Directory LDAP integration module',
  controllers: [LdapTool],
  providers: [LdapService, LdapTool],
  exports: [LdapService]
})
export class LdapModule {}
