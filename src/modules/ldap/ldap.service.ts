import { Injectable } from '@nitrostack/core';
import { Client } from 'ldapts';

@Injectable()
export class LdapService {
    private client: Client | null = null;

    private getLdapConfig() {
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
    async connect(): Promise<void> {
        if (this.client) {
            return; // Already connected
        }

        const config = this.getLdapConfig();
        const url = `ldap://${config.host}:${config.port}`;

        try {
            this.client = new Client({ url });
            await this.client.bind(config.username, config.password);
        } catch (error: any) {
            this.client = null;
            throw new Error(`Failed to connect/bind to LDAP server at ${url}: ${error.message || error}`);
        }
    }

    /**
     * Unbind and disconnect from the LDAP server.
     */
    async disconnect(): Promise<void> {
        if (!this.client) {
            return;
        }

        try {
            await this.client.unbind();
        } catch (error: any) {
            throw new Error(`Failed to disconnect from LDAP server: ${error.message || error}`);
        } finally {
            this.client = null;
        }
    }

    /**
     * Enumerates AD users.
     */
    async enumerateUsers(): Promise<Record<string, any>[]> {
        await this.connect();
        try {
            const config = this.getLdapConfig();
            const response = await this.client!.search(config.baseDn, {
                filter: '(&(objectClass=user)(!(objectClass=computer)))',
                scope: 'sub',
                sizeLimit: 1000,
                attributes: [
                    'cn',
                    'distinguishedName',
                    'sAMAccountName',
                    'memberOf',
                    'userPrincipalName'
                ]
            });

            return response.searchEntries.map((entry) => ({
                cn: entry.cn,
                distinguishedName: entry.distinguishedName,
                sAMAccountName: entry.sAMAccountName,
                memberOf: entry.memberOf,
                userPrincipalName: entry.userPrincipalName
            }));
        } catch (error: any) {
            throw new Error(`LDAP user enumeration failed: ${error.message || error}`);
        } finally {
            await this.disconnect();
        }
    }

    /**
     * Enumerates AD groups.
     */
    async enumerateGroups(): Promise<Record<string, any>[]> {
        await this.connect();
        try {
            const config = this.getLdapConfig();
            const response = await this.client!.search(config.baseDn, {
                filter: '(objectClass=group)',
                scope: 'sub',
                attributes: ['cn', 'distinguishedName', 'member']
            });

            return response.searchEntries.map((entry) => ({
                cn: entry.cn,
                distinguishedName: entry.distinguishedName,
                member: entry.member
            }));
        } catch (error: any) {
            throw new Error(`LDAP group enumeration failed: ${error.message || error}`);
        } finally {
            await this.disconnect();
        }
    }

    /**
     * Enumerates AD computers.
     */
    async enumerateComputers(): Promise<Record<string, any>[]> {
        await this.connect();
        try {
            const config = this.getLdapConfig();
            const response = await this.client!.search(config.baseDn, {
                filter: '(|(cn=DC01)(cn=DC02)(cn=FS01)(cn=SQL01)(cn=MAIL01)(cn=WEB01))',
                scope: 'sub',
                sizeLimit: 1000,
                attributes: ['cn', 'distinguishedName', 'operatingSystem', 'dNSHostName']
            });

            return response.searchEntries.map((entry) => ({
                cn: entry.cn,
                distinguishedName: entry.distinguishedName,
                operatingSystem: entry.operatingSystem,
                dNSHostName: entry.dNSHostName
            }));
        } catch (error: any) {
            throw new Error(`LDAP computer enumeration failed: ${error.message || error}`);
        } finally {
            await this.disconnect();
        }
    }
}
