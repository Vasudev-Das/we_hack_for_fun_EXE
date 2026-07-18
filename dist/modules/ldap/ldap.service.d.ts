export declare class LdapService {
    private client;
    private getLdapConfig;
    /**
     * Connect and bind to the LDAP server.
     */
    connect(): Promise<void>;
    /**
     * Unbind and disconnect from the LDAP server.
     */
    disconnect(): Promise<void>;
    /**
     * Enumerates AD users.
     */
    enumerateUsers(): Promise<Record<string, any>[]>;
    /**
     * Enumerates AD groups.
     */
    enumerateGroups(): Promise<Record<string, any>[]>;
    /**
     * Enumerates AD computers.
     */
    enumerateComputers(): Promise<Record<string, any>[]>;
}
//# sourceMappingURL=ldap.service.d.ts.map