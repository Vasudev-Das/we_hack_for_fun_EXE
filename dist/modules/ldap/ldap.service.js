var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
import { Injectable } from '@nitrostack/core';
import { Client } from 'ldapts';
function decodeSid(buffer) {
    if (!buffer || buffer.length < 8)
        return '';
    const revision = buffer.readUInt8(0);
    const subAuthorityCount = buffer.readUInt8(1);
    let identifierAuthority = 0;
    for (let i = 0; i < 6; i++) {
        identifierAuthority = (identifierAuthority * 256) + buffer.readUInt8(2 + i);
    }
    let sid = `S-${revision}-${identifierAuthority}`;
    for (let i = 0; i < subAuthorityCount; i++) {
        sid += `-${buffer.readUInt32LE(8 + (i * 4))}`;
    }
    return sid;
}
function decodeGuid(buffer) {
    if (!buffer || buffer.length !== 16)
        return '';
    return [
        buffer.toString('hex', 0, 4),
        buffer.toString('hex', 4, 6),
        buffer.toString('hex', 6, 8),
        buffer.toString('hex', 8, 10),
        buffer.toString('hex', 10, 16)
    ].join('-');
}
function formatSid(sid) {
    if (Buffer.isBuffer(sid)) {
        try {
            return decodeSid(sid);
        }
        catch {
            return sid.toString('hex');
        }
    }
    return sid;
}
function formatGuid(guid) {
    if (Buffer.isBuffer(guid)) {
        try {
            return decodeGuid(guid);
        }
        catch {
            return guid.toString('hex');
        }
    }
    return guid;
}
let LdapService = class LdapService {
    client = null;
    getLdapConfig() {
        const host = process.env.LDAP_HOST;
        const port = process.env.LDAP_PORT || '389';
        const baseDn = process.env.LDAP_BASE_DN;
        const username = process.env.LDAP_USERNAME;
        const password = process.env.LDAP_PASSWORD;
        if (!host) {
            throw new Error('LDAP_HOST is not configured in the environment.');
        }
        if (!baseDn) {
            throw new Error('LDAP_BASE_DN is not configured in the environment.');
        }
        if (!username) {
            throw new Error('LDAP_USERNAME is not configured in the environment.');
        }
        if (!password) {
            throw new Error('LDAP_PASSWORD is not configured in the environment.');
        }
        return { host, port, baseDn, username, password };
    }
    /**
     * Connect and bind to the LDAP server.
     */
    async connect() {
        if (this.client) {
            return; // Already connected
        }
        const config = this.getLdapConfig();
        const url = `ldap://${config.host}:${config.port}`;
        try {
            this.client = new Client({ url });
            await this.client.bind(config.username, config.password);
        }
        catch (error) {
            this.client = null;
            throw new Error(`Failed to connect/bind to LDAP server at ${url}: ${error.message || error}`);
        }
    }
    /**
     * Unbind and disconnect from the LDAP server.
     */
    async disconnect() {
        if (!this.client) {
            return;
        }
        try {
            await this.client.unbind();
        }
        catch (error) {
            throw new Error(`Failed to disconnect from LDAP server: ${error.message || error}`);
        }
        finally {
            this.client = null;
        }
    }
    /**
     * Enumerates AD users.
     */
    async enumerateUsers() {
        await this.connect();
        try {
            const config = this.getLdapConfig();
            const response = await this.client.search(config.baseDn, {
                filter: '(&(objectClass=user)(!(objectClass=computer)))',
                scope: 'sub',
                sizeLimit: 1000,
                attributes: [
                    'cn',
                    'distinguishedName',
                    'sAMAccountName',
                    'memberOf',
                    'primaryGroupID',
                    'objectSid',
                    'objectGUID',
                    'userPrincipalName'
                ]
            });
            return response.searchEntries.map((entry) => ({
                cn: entry.cn,
                distinguishedName: entry.distinguishedName,
                sAMAccountName: entry.sAMAccountName,
                memberOf: entry.memberOf,
                primaryGroupID: entry.primaryGroupID,
                objectSid: formatSid(entry.objectSid),
                objectGUID: formatGuid(entry.objectGUID),
                userPrincipalName: entry.userPrincipalName
            }));
        }
        catch (error) {
            throw new Error(`LDAP user enumeration failed: ${error.message || error}`);
        }
        finally {
            await this.disconnect();
        }
    }
    /**
     * Enumerates AD groups.
     */
    async enumerateGroups() {
        await this.connect();
        try {
            const config = this.getLdapConfig();
            const response = await this.client.search(config.baseDn, {
                filter: '(objectClass=group)',
                scope: 'sub',
                attributes: ['cn', 'distinguishedName', 'member', 'objectSid', 'objectGUID']
            });
            return response.searchEntries.map((entry) => ({
                cn: entry.cn,
                distinguishedName: entry.distinguishedName,
                member: entry.member,
                objectSid: formatSid(entry.objectSid),
                objectGUID: formatGuid(entry.objectGUID)
            }));
        }
        catch (error) {
            throw new Error(`LDAP group enumeration failed: ${error.message || error}`);
        }
        finally {
            await this.disconnect();
        }
    }
    /**
     * Enumerates AD computers.
     */
    async enumerateComputers() {
        await this.connect();
        try {
            const config = this.getLdapConfig();
            const response = await this.client.search(config.baseDn, {
                filter: '(|(cn=DC01)(cn=DC02)(cn=FS01)(cn=SQL01)(cn=MAIL01)(cn=WEB01))',
                scope: 'sub',
                sizeLimit: 1000,
                attributes: ['cn', 'distinguishedName', 'operatingSystem', 'dNSHostName', 'memberOf', 'objectSid']
            });
            return response.searchEntries.map((entry) => ({
                cn: entry.cn,
                distinguishedName: entry.distinguishedName,
                operatingSystem: entry.operatingSystem,
                dNSHostName: entry.dNSHostName,
                memberOf: entry.memberOf,
                objectSid: formatSid(entry.objectSid)
            }));
        }
        catch (error) {
            throw new Error(`LDAP computer enumeration failed: ${error.message || error}`);
        }
        finally {
            await this.disconnect();
        }
    }
};
LdapService = __decorate([
    Injectable()
], LdapService);
export { LdapService };
//# sourceMappingURL=ldap.service.js.map