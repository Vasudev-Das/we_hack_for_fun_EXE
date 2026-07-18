/**
 * MITRE ATT&CK Technique Catalogue — ADStrike
 *
 * Data-driven lookup table keyed by ATT&CK technique / sub-technique id.
 *
 * Coverage scope:
 *   - Every technique id present in fixtures/assets.json (T1187, T1649,
 *     T1558, T1558.003, T1003.006, T1110.002, T1078.002, T1566, T1649)
 *   - Every technique id referenced in graph-builder.service.ts MITRE sets
 *     (T1134, T1134.001, T1134.003, T1550, T1550.002, T1550.003,
 *      T1563, T1563.001, T1563.002, T1003, T1484, T1484.001, T1484.002,
 *      T1222, T1222.001, T1222.002)
 *   - Full breadth of Active Directory ATT&CK techniques routinely surfaced
 *     in enterprise red-team engagements (BloodHound, Rubeus, Impacket TTPs)
 *
 * Adding a new technique:
 *   1. Append a new MitreTechniqueEntry to TECHNIQUE_CATALOGUE.
 *   2. No code changes required in MitreMapperService — it rebuilds
 *      its lookup index on first access.
 *
 * Sources: MITRE ATT&CK Enterprise v14 (https://attack.mitre.org)
 */
export const TECHNIQUE_CATALOGUE = [
    // ===========================================================================
    // T1003 — OS Credential Dumping (parent + sub-techniques)
    // ===========================================================================
    {
        id: 'T1003',
        name: 'OS Credential Dumping',
        tactic: 'Credential Access',
        description: 'Adversaries attempt to dump credentials to obtain account login information, typically in the form of a hash or cleartext password. Techniques include LSASS memory dumping, SAM database extraction, and NTDS.dit access.',
        detections: [
            'Monitor for LSASS memory access (e.g. OpenProcess with PROCESS_VM_READ against lsass.exe)',
            'Alert on access to %SystemRoot%\\system32\\config\\SAM and SECURITY hives',
            'Detect volume shadow copy creation followed by file copy from SYSTEM/NTDS paths',
            'Correlate Event ID 4662 (Object Access) for Directory Service objects with DS-Replication-Get-Changes-All right',
            'Use Microsoft Defender Credential Guard to block LSASS access from user-mode processes'
        ],
        mitigations: [
            'M1043 — Credential Access Protection: enable Windows Credential Guard',
            'M1027 — Password Policies: enforce LAPS for local admin accounts',
            'M1026 — Privileged Account Management: restrict accounts with DS-Replication rights',
            'M1028 — Operating System Configuration: enable Protected Users security group',
            'M1017 — User Training: phishing-resistant MFA for all privileged accounts'
        ],
        prevalence: 'very-high',
        url: 'https://attack.mitre.org/techniques/T1003/',
        adRelevant: true
    },
    {
        id: 'T1003.006',
        name: 'OS Credential Dumping: DCSync',
        parentId: 'T1003',
        tactic: 'Credential Access',
        description: 'Adversaries with DS-Replication-Get-Changes-All permission (typically Domain Admins or delegated accounts) use the Directory Replication Service Remote Protocol (MS-DRSR) to request credential material for any account, including KRBTGT. The attack does not require local access to a Domain Controller.',
        detections: [
            'Alert on Event ID 4662 with Object Access for domain object where Properties includes DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)',
            'Monitor for network connections from non-DC hosts to TCP 445 / 135 on DCs using DRSUAPI',
            'Detect Mimikatz/Impacket secretsdump DCSync signatures in EDR telemetry',
            'SIEM rule: source IP ≠ known DC IP issuing DRS replication requests',
            'Alert on multiple DS-Replication-Get-Changes events from a single non-DC source within a short window'
        ],
        mitigations: [
            'M1026 — Privileged Account Management: audit and remove unnecessary DS-Replication-Get-Changes-All ACEs',
            'M1032 — Multi-factor Authentication: require MFA for all Domain Admin accounts',
            'M1028 — Operating System Configuration: add KRBTGT and DA accounts to Protected Users group',
            'M1027 — Password Policies: rotate KRBTGT password twice after any suspected compromise',
            'M1049 — Antivirus/Antimalware: deploy EDR with DCSync detection rules'
        ],
        prevalence: 'very-high',
        url: 'https://attack.mitre.org/techniques/T1003/006/',
        adRelevant: true
    },
    // ===========================================================================
    // T1078 — Valid Accounts
    // ===========================================================================
    {
        id: 'T1078',
        name: 'Valid Accounts',
        tactic: 'Defense Evasion',
        additionalTactics: ['Persistence', 'Privilege Escalation', 'Initial Access'],
        description: 'Adversaries obtain and abuse valid credentials to authenticate to services and move laterally. Obtained credentials may be used to bypass access controls, establish persistence, and evade detection by blending with legitimate user activity.',
        detections: [
            'Baseline and alert on logon time anomalies for privileged accounts (Event ID 4624, 4648)',
            'Detect credential use from unusual source IPs or geographies',
            'Monitor for concurrent logins from the same account to multiple hosts',
            'Alert on accounts logging in outside business hours, especially Domain Admins',
            'Correlate Kerberos TGT requests (Event ID 4768) with known baselines per account'
        ],
        mitigations: [
            'M1032 — Multi-factor Authentication: enforce MFA for all privileged accounts',
            'M1026 — Privileged Account Management: tier-0 accounts must never log on to tier-1/2 assets',
            'M1036 — Account Use Policies: set account lockout thresholds and review stale accounts quarterly',
            'M1017 — User Training: security awareness for phishing and social engineering',
            'M1018 — User Account Management: disable or remove accounts unused for 90+ days'
        ],
        prevalence: 'very-high',
        url: 'https://attack.mitre.org/techniques/T1078/',
        adRelevant: true
    },
    {
        id: 'T1078.002',
        name: 'Valid Accounts: Domain Accounts',
        parentId: 'T1078',
        tactic: 'Defense Evasion',
        additionalTactics: ['Persistence', 'Privilege Escalation', 'Initial Access'],
        description: 'Adversaries compromise valid domain accounts to authenticate to internal services using Domain credentials. These accounts have access to resources and systems defined by the AD ACL and group membership, enabling lateral movement across the domain.',
        detections: [
            'Alert on domain accounts logging in to systems not included in their normal access baseline',
            'Detect Pass-the-Hash (Event ID 4624 LogonType 9 with NTLMv1) from non-domain-joined hosts',
            'Monitor Kerberos ticket requests (TGS-REQ, Event ID 4769) for unusual service class access',
            'Alert on admin accounts using interactive logon (LogonType 2) on non-Tier-0 systems',
            'Correlate failed logon spike (Event ID 4625) followed by success from same source'
        ],
        mitigations: [
            'M1032 — Multi-factor Authentication: enforce phishing-resistant MFA (FIDO2/WHfB)',
            'M1026 — Privileged Account Management: separate admin accounts per tier (PAM)',
            'M1028 — Operating System Configuration: enable Credential Guard on all endpoints',
            'M1030 — Network Segmentation: restrict lateral movement paths via host-based firewall',
            'M1036 — Account Use Policies: disable NTLM where Kerberos is available'
        ],
        prevalence: 'very-high',
        url: 'https://attack.mitre.org/techniques/T1078/002/',
        adRelevant: true
    },
    // ===========================================================================
    // T1110 — Brute Force
    // ===========================================================================
    {
        id: 'T1110',
        name: 'Brute Force',
        tactic: 'Credential Access',
        description: 'Adversaries attempt to access accounts by systematically guessing passwords or using obtained password hashes. Techniques include dictionary attacks, credential stuffing, and offline hash cracking.',
        detections: [
            'Alert on Event ID 4625 (failed logon) threshold exceeded per source within a time window',
            'Detect Kerberos pre-authentication failures (Event ID 4771) in bulk',
            'Monitor for password spray patterns: low attempts across many accounts from one source',
            'Alert on accounts approaching lockout threshold (Event ID 4740)',
            'Correlate successful logon after prior failures from the same source IP'
        ],
        mitigations: [
            'M1036 — Account Use Policies: configure account lockout (3–5 attempts, 30-min lockout)',
            'M1032 — Multi-factor Authentication: MFA prevents credential-only compromise',
            'M1027 — Password Policies: enforce minimum 16-character passwords with complexity',
            'M1018 — User Account Management: disable built-in Administrator accounts; use LAPS',
            'M1030 — Network Segmentation: block RDP/SMB from non-authorised networks'
        ],
        prevalence: 'very-high',
        url: 'https://attack.mitre.org/techniques/T1110/',
        adRelevant: true
    },
    {
        id: 'T1110.002',
        name: 'Brute Force: Password Cracking',
        parentId: 'T1110',
        tactic: 'Credential Access',
        description: 'Adversaries crack password hashes obtained from memory dumps, NTDS.dit, or service ticket requests (Kerberoasting) offline using GPU-accelerated tools such as Hashcat or John the Ripper. Weak passwords are cracked in seconds to minutes.',
        detections: [
            'Detect Kerberoasting by monitoring for TGS-REQ with RC4 encryption type (0x17) for SPNs (Event ID 4769)',
            'Alert on bulk TGS requests for multiple SPNs from a single source within minutes',
            'Monitor for volume shadow copy creation (EventID 7036 VSS, EventID 4688 vssadmin) followed by NTDS.dit access',
            'Correlate LSASS process access events with subsequent credential use from unusual locations',
            'Use honeypot SPNs — any TGS for a non-existent SPN is immediately suspicious'
        ],
        mitigations: [
            'M1027 — Password Policies: enforce 25+ character passwords for service accounts; prefer gMSA',
            'M1026 — Privileged Account Management: audit all SPN registrations; remove unnecessary SPNs',
            'M1041 — Encrypt Sensitive Information: ensure AES256 encryption is preferred over RC4 for Kerberos',
            'M1028 — Operating System Configuration: add service accounts to Protected Users group',
            'M1047 — Audit: quarterly SPN audit to detect new/unauthorized SPN registrations'
        ],
        prevalence: 'very-high',
        url: 'https://attack.mitre.org/techniques/T1110/002/',
        adRelevant: true
    },
    // ===========================================================================
    // T1134 — Access Token Manipulation / Delegation
    // ===========================================================================
    {
        id: 'T1134',
        name: 'Access Token Manipulation',
        tactic: 'Privilege Escalation',
        additionalTactics: ['Defense Evasion'],
        description: 'Adversaries manipulate access tokens to operate under a different user or system security context. In AD environments this includes token impersonation (SeImpersonatePrivilege), Kerberos delegation abuse, and S4U2Proxy/S4U2Self attacks.',
        detections: [
            'Alert on SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege use by non-SYSTEM processes',
            'Detect S4U2Proxy / S4U2Self Kerberos requests (PA-FOR-USER in AS-REQ, Event ID 4769 with TGS-REQ type)',
            'Monitor for CreateProcessWithTokenW / DuplicateToken from unexpected processes',
            'Alert on Kerberos ticket requests for services the source account should not need',
            'Correlate unconstrained delegation events with new logon sessions on DCs'
        ],
        mitigations: [
            'M1026 — Privileged Account Management: remove SeImpersonatePrivilege from service accounts where not required',
            'M1028 — Operating System Configuration: mark sensitive accounts as "Account is sensitive and cannot be delegated"',
            'M1018 — User Account Management: move privileged accounts to Protected Users group',
            'M1047 — Audit: audit delegation settings quarterly; block unconstrained delegation enterprise-wide',
            'M1030 — Network Segmentation: restrict DC-to-non-DC network paths for DRSUAPI'
        ],
        prevalence: 'high',
        url: 'https://attack.mitre.org/techniques/T1134/',
        adRelevant: true
    },
    {
        id: 'T1134.001',
        name: 'Access Token Manipulation: Token Impersonation/Theft',
        parentId: 'T1134',
        tactic: 'Privilege Escalation',
        additionalTactics: ['Defense Evasion'],
        description: 'Adversaries duplicate or steal access tokens from running processes to escalate privileges or impersonate other users. In AD environments this enables lateral movement to hosts where privileged users have active sessions.',
        detections: [
            'Alert on API calls DuplicateToken, OpenProcessToken, ImpersonateLoggedOnUser from non-system processes',
            'Detect incognito-style token theft tools via memory scanning (AV/EDR)',
            'Monitor for process creation events where parent and created-process token owners differ',
            'Alert on Kerberos TGS requests by a process running under an impersonated token',
            'Correlate Event ID 4648 (explicit credential use) with no corresponding user logon'
        ],
        mitigations: [
            'M1026 — Privileged Account Management: enforce no interactive logon for service accounts',
            'M1028 — Operating System Configuration: restrict SeImpersonatePrivilege to LOCAL SERVICE / NETWORK SERVICE only',
            'M1018 — User Account Management: add tier-0 admins to Protected Users group',
            'M1049 — Antivirus/Antimalware: deploy EDR with token-theft behavioral detection',
            'M1038 — Execution Prevention: constrain which processes can call Win32 token APIs'
        ],
        prevalence: 'high',
        url: 'https://attack.mitre.org/techniques/T1134/001/',
        adRelevant: true
    },
    {
        id: 'T1134.003',
        name: 'Access Token Manipulation: Make and Impersonate Token',
        parentId: 'T1134',
        tactic: 'Privilege Escalation',
        additionalTactics: ['Defense Evasion'],
        description: 'Adversaries create a new access token using LogonUser and then call ImpersonateLoggedOnUser or CreateProcessWithTokenW to execute code under a different identity, without having the target user\'s current Kerberos tickets.',
        detections: [
            'Monitor for LogonUser API calls with LOGON32_LOGON_NEW_CREDENTIALS (LogonType 9) from interactive processes',
            'Alert on CreateProcessWithTokenW called from non-privileged parent processes',
            'Detect Event ID 4648 (explicit credentials) where the subject account differs from the new logon account',
            'Correlate new logon sessions (Event ID 4624, Type 9) with process creation shortly after'
        ],
        mitigations: [
            'M1026 — Privileged Account Management: enforce tiered admin model; no tier-0 credentials on tier-1 hosts',
            'M1028 — Operating System Configuration: enable Windows Defender Credential Guard',
            'M1038 — Execution Prevention: application control to restrict token manipulation tools'
        ],
        prevalence: 'medium',
        url: 'https://attack.mitre.org/techniques/T1134/003/',
        adRelevant: true
    },
    // ===========================================================================
    // T1187 — Forced Authentication
    // ===========================================================================
    {
        id: 'T1187',
        name: 'Forced Authentication',
        tactic: 'Credential Access',
        description: 'Adversaries coerce Windows hosts to authenticate to an attacker-controlled server, capturing NTLM hashes or relaying credentials. Coercion primitives include MS-RPRN (PrinterBug), MS-EFSRPC (PetitPotam), MS-DFSNM, and WebDAV. Commonly chained with NTLM relay to LDAP or AD CS for privilege escalation.',
        detections: [
            'Monitor for EFS RPC calls (MS-EFSRPC EfsRpcOpenFileRaw) from non-admin sources — Event ID 5145',
            'Alert on SMB connections from DCs to non-DC hosts on ports 139/445 (potential PrinterBug)',
            'Detect NTLM authentication to non-DC hosts by machine accounts (DC$) — Event ID 4624 with NTLM',
            'Alert on HTTP authentication requests (401/407 with NTLM WWW-Authenticate) from machine accounts',
            'Monitor for new connections from DC to hosts running Responder-like tools (via NDR/IDS)'
        ],
        mitigations: [
            'M1042 — Disable or Remove Feature or Program: disable Print Spooler on all DCs (Stop-Service Spooler)',
            'M1049 — Antivirus/Antimalware: block Responder/Inveigh with AV signatures; monitor relay tooling',
            'M1037 — Filter Network Traffic: enforce LDAP signing and channel binding on all DCs',
            'M1054 — Software Configuration: enable Extended Protection for Authentication on IIS/AD CS',
            'M1050 — Exploit Protection: enable EFSRPC restrictions via GPO (Windows 11 / 2022 patch)'
        ],
        prevalence: 'high',
        url: 'https://attack.mitre.org/techniques/T1187/',
        adRelevant: true
    },
    // ===========================================================================
    // T1222 — File and Directory Permissions Modification (ACL abuse)
    // ===========================================================================
    {
        id: 'T1222',
        name: 'File and Directory Permissions Modification',
        tactic: 'Defense Evasion',
        description: 'Adversaries modify ACLs on files, directories, and AD objects to circumvent permissions or maintain access. In AD, this includes WriteDACL, WriteOwner, and GenericAll rights that allow the holder to grant themselves arbitrary permissions on target objects.',
        detections: [
            'Alert on Event ID 4670 (Permissions on an object were changed) for sensitive AD objects',
            'Monitor SACL changes on Domain, DC OU, and AdminSDHolder objects (Event ID 4662)',
            'Alert on accounts modifying ACLs on Tier-0 objects (DC accounts, KRBTGT, Domain Admins)',
            'Detect Set-Acl / icacls / dsacls calls from non-admin accounts in PowerShell transcripts',
            'Use BloodHound-style ACL enumeration to baseline and alert on new GenericAll/WriteDACL grants'
        ],
        mitigations: [
            'M1022 — Restrict File and Directory Permissions: enforce least-privilege ACLs; review AdminSDHolder ACL quarterly',
            'M1026 — Privileged Account Management: limit WriteDACL/WriteOwner to AD Platform Team',
            'M1047 — Audit: enable SACL auditing on Domain object and all Tier-0 OU containers',
            'M1028 — Operating System Configuration: enable Protected Users; block delegation on DA accounts',
            'M1030 — Network Segmentation: restrict LDAP modification paths to authorised admin hosts'
        ],
        prevalence: 'medium',
        url: 'https://attack.mitre.org/techniques/T1222/',
        adRelevant: true
    },
    {
        id: 'T1222.001',
        name: 'File and Directory Permissions Modification: Windows File and Directory Permissions Modification',
        parentId: 'T1222',
        tactic: 'Defense Evasion',
        description: 'Adversaries use Windows-native tools (cacls, icacls, attrib, takeown) or PowerShell (Set-Acl) to modify file system and AD object permissions, enabling persistent access or privilege escalation via ACL abuse.',
        detections: [
            'Alert on icacls.exe / cacls.exe / takeown.exe execution on sensitive paths from non-admin users',
            'Monitor PowerShell Set-Acl cmdlet targeting SYSVOL, NTDS, or registry hives (Script Block Logging)',
            'Alert on Event ID 4670 for sensitive registry keys (SAM, SECURITY, SYSTEM hives)',
            'Correlate permission changes with subsequent access from the modified object'
        ],
        mitigations: [
            'M1022 — Restrict File and Directory Permissions: enforce read-only SACL on SYSVOL and NETLOGON',
            'M1026 — Privileged Account Management: block standard users from running takeown / icacls on system paths',
            'M1047 — Audit: audit file permission changes on %SystemRoot% and AD Database paths'
        ],
        prevalence: 'medium',
        url: 'https://attack.mitre.org/techniques/T1222/001/',
        adRelevant: false
    },
    {
        id: 'T1222.002',
        name: 'File and Directory Permissions Modification: Linux and Mac File and Directory Permissions Modification',
        parentId: 'T1222',
        tactic: 'Defense Evasion',
        description: 'Adversaries use chmod, chown, or chattr to modify permissions on Linux/macOS systems. In AD-integrated Linux environments (SSSD, Winbind), this can affect Kerberos keytab files and Samba-joined hosts.',
        detections: [
            'Alert on chmod 777 on Kerberos keytab files (/etc/krb5.keytab)',
            'Monitor chown commands targeting /etc/sssd/ or /var/lib/samba/private/',
            'Detect auditd rule violations for sensitive path modifications'
        ],
        mitigations: [
            'M1022 — Restrict File and Directory Permissions: enforce 0600 on keytab files',
            'M1018 — User Account Management: restrict sudo to minimal required commands',
            'M1047 — Audit: enable auditd rules for sensitive file permission changes'
        ],
        prevalence: 'low',
        url: 'https://attack.mitre.org/techniques/T1222/002/',
        adRelevant: false
    },
    // ===========================================================================
    // T1484 — Domain Policy Modification
    // ===========================================================================
    {
        id: 'T1484',
        name: 'Domain Policy Modification',
        tactic: 'Defense Evasion',
        additionalTactics: ['Privilege Escalation'],
        description: 'Adversaries with Domain Admin or equivalent privileges modify domain-wide policies — including Group Policy Objects, domain trusts, and the Default Domain Policy — to maintain access, escalate privileges, or weaken defences.',
        detections: [
            'Alert on Group Policy Object creation, deletion, or modification (Event ID 5136, 5137, 5141)',
            'Monitor for changes to Default Domain Policy and Default Domain Controllers Policy',
            'Alert on WMI queries or LDAP operations targeting GPO-related objects from non-admin workstations',
            'Detect PowerShell cmdlets New-GPO, Set-GPRegistryValue, Set-GPLink from non-authorised sources',
            'Monitor replication of modified GPOs via SYSVOL (FRS/DFSR) replication events'
        ],
        mitigations: [
            'M1047 — Audit: enable audit policy for Group Policy modifications (Event ID 5136/5137/5141)',
            'M1022 — Restrict File and Directory Permissions: lock SYSVOL NTFS permissions to prevent GPO tampering',
            'M1026 — Privileged Account Management: scope GPO edit rights to dedicated GPO-admin accounts',
            'M1018 — User Account Management: use Read-Only Domain Controllers for branch offices',
            'M1030 — Network Segmentation: restrict LDAP write access to admin subnets only'
        ],
        prevalence: 'medium',
        url: 'https://attack.mitre.org/techniques/T1484/',
        adRelevant: true
    },
    {
        id: 'T1484.001',
        name: 'Domain Policy Modification: Group Policy Modification',
        parentId: 'T1484',
        tactic: 'Defense Evasion',
        additionalTactics: ['Privilege Escalation'],
        description: 'Adversaries with GPO edit rights modify Group Policy Objects to execute code, disable security tools, create scheduled tasks, or add accounts to local admin groups across all machines in targeted OUs. This enables mass lateral movement and persistence at scale.',
        detections: [
            'Alert on Event ID 5136 (directory service object modified) for GPO CN objects',
            'Monitor for new scheduled tasks or startup scripts added to existing GPOs',
            'Detect modification of computer\\ or user\\ policy sections of existing GPOs that add admin accounts',
            'Alert on GPO link changes (GPO linked to Tier-0 OUs) — Event ID 5136 for gPLink attribute',
            'Use GPO versioning baselines — alert on version counter increment for sensitive GPOs'
        ],
        mitigations: [
            'M1047 — Audit: baseline all GPO versions; alert on any unplanned GPO version increment',
            'M1026 — Privileged Account Management: require Change Management approval for GPO modifications',
            'M1022 — Restrict File and Directory Permissions: restrict WriteDACL on all production GPO objects',
            'M1054 — Software Configuration: enable Authenticated Users read-only on SYSVOL scripts directory'
        ],
        prevalence: 'medium',
        url: 'https://attack.mitre.org/techniques/T1484/001/',
        adRelevant: true
    },
    {
        id: 'T1484.002',
        name: 'Domain Policy Modification: Domain Trust Modification',
        parentId: 'T1484',
        tactic: 'Defense Evasion',
        additionalTactics: ['Privilege Escalation'],
        description: 'Adversaries with Enterprise Admin or Domain Admin privileges add new domain or forest trusts, or modify existing trust attributes (e.g. disable SID filtering), enabling cross-domain / cross-forest lateral movement and SID history injection attacks.',
        detections: [
            'Alert on netdom or PowerShell New-ADForeignSecurityPrincipal/Add-ADTrust operations',
            'Monitor Event ID 4706 (A new trust was created) and Event ID 4707 (A trust to a domain was removed)',
            'Alert on changes to SID filtering status (Event ID 4716 — Trusted Domain Information Changed)',
            'Detect new inter-domain authentication activity to previously unseen domains in network logs'
        ],
        mitigations: [
            'M1047 — Audit: alert on any trust creation or modification event (Event ID 4706/4707/4716)',
            'M1026 — Privileged Account Management: restrict trust management to a dedicated forest admin account',
            'M1054 — Software Configuration: enable SID filtering on all external trusts; disable SIDHistory by default',
            'M1030 — Network Segmentation: block inter-forest Kerberos traffic where trusts do not exist'
        ],
        prevalence: 'low',
        url: 'https://attack.mitre.org/techniques/T1484/002/',
        adRelevant: true
    },
    // ===========================================================================
    // T1550 — Use Alternate Authentication Material
    // ===========================================================================
    {
        id: 'T1550',
        name: 'Use Alternate Authentication Material',
        tactic: 'Defense Evasion',
        additionalTactics: ['Lateral Movement'],
        description: 'Adversaries use credential material other than plaintext passwords — such as password hashes, Kerberos tickets, or application access tokens — to authenticate and move laterally without triggering standard credential-theft alerts.',
        detections: [
            'Detect NTLM authentication (Event ID 4624 LogonType 3 with NTLM) where Kerberos is expected',
            'Alert on Kerberos ticket use from unusual source IPs or outside normal working hours',
            'Monitor for Pass-the-Hash indicators: LogonType 3 with NTLM, NewCredentials flag (Event ID 4624)',
            'Correlate application token reuse with unusual access patterns (access after token issuance from different source IP)'
        ],
        mitigations: [
            'M1051 — Update Software: deploy KB2871997 to mitigate pass-the-hash on Windows systems',
            'M1052 — User Account Control: require UAC elevation for pass-the-hash paths',
            'M1018 — User Account Management: configure Protected Users group for all privileged accounts',
            'M1026 — Privileged Account Management: disable NTLM authentication for domain admin accounts',
            'M1032 — Multi-factor Authentication: enforce MFA to prevent credential-only lateral movement'
        ],
        prevalence: 'very-high',
        url: 'https://attack.mitre.org/techniques/T1550/',
        adRelevant: true
    },
    {
        id: 'T1550.002',
        name: 'Use Alternate Authentication Material: Pass the Hash',
        parentId: 'T1550',
        tactic: 'Defense Evasion',
        additionalTactics: ['Lateral Movement'],
        description: 'Adversaries authenticate using NTLM hashes without needing the plaintext password. The hash is used directly in the NTLM authentication protocol, enabling lateral movement to systems that accept NTLM authentication.',
        detections: [
            'Alert on Event ID 4624 (LogonType 3, NTLM) where source is non-DC and account is privileged',
            'Detect NTLM authentication attempts using non-RID 500 local admin accounts (mitigated by KB2871997 selective auth)',
            'Monitor for Mimikatz sekurlsa::pth signatures in EDR telemetry',
            'Alert on lateral movement to multiple hosts within short time window using same account',
            'Correlate successful NTLM logon (Event ID 4624) with no preceding interactive logon (Event ID 4648) from that source'
        ],
        mitigations: [
            'M1051 — Update Software: ensure KB2871997 is deployed domain-wide',
            'M1026 — Privileged Account Management: enforce LAPS for local admin accounts; randomise passwords',
            'M1028 — Operating System Configuration: disable NTLM v1 enterprise-wide via GPO',
            'M1030 — Network Segmentation: block SMB/WMI lateral movement paths with host-based firewall'
        ],
        prevalence: 'very-high',
        url: 'https://attack.mitre.org/techniques/T1550/002/',
        adRelevant: true
    },
    {
        id: 'T1550.003',
        name: 'Use Alternate Authentication Material: Pass the Ticket',
        parentId: 'T1550',
        tactic: 'Defense Evasion',
        additionalTactics: ['Lateral Movement'],
        description: 'Adversaries steal Kerberos tickets from LSASS memory and inject them into a new logon session, impersonating the ticket owner without needing the account password. Golden Ticket and Silver Ticket attacks are variants that forge tickets from obtained key material.',
        detections: [
            'Detect Rubeus/Mimikatz ticket injection via API monitoring (LsaCallAuthenticationPackage with KERB_SUBMIT_TKT_REQUEST)',
            'Alert on Kerberos tickets sourced from memory-injection tools (EDR behavioral detection)',
            'Monitor for TGT or TGS tickets with unusually long lifetime (Golden Ticket default = 10 years)',
            'Detect Event ID 4768/4769 ticket requests with RC4 encryption where AES256 is baseline',
            'Alert on TGS requests where ticket source DC does not match issuing DC in Kerberos PAC'
        ],
        mitigations: [
            'M1027 — Password Policies: rotate KRBTGT password twice to invalidate all outstanding Golden Tickets',
            'M1028 — Operating System Configuration: enable Windows Defender Credential Guard',
            'M1026 — Privileged Account Management: add privileged accounts to Protected Users group',
            'M1041 — Encrypt Sensitive Information: enforce AES256 Kerberos encryption; disable RC4',
            'M1018 — User Account Management: enable Kerberos armoring (FAST) on all domain-joined systems'
        ],
        prevalence: 'high',
        url: 'https://attack.mitre.org/techniques/T1550/003/',
        adRelevant: true
    },
    // ===========================================================================
    // T1558 — Steal or Forge Kerberos Tickets
    // ===========================================================================
    {
        id: 'T1558',
        name: 'Steal or Forge Kerberos Tickets',
        tactic: 'Credential Access',
        description: 'Adversaries steal, forge, or decrypt Kerberos tickets to authenticate as any domain principal. Sub-techniques include Golden Ticket (forging TGTs using KRBTGT hash), Silver Ticket (forging TGS using service account hash), Kerberoasting (cracking TGS hashes offline), and AS-REP Roasting (cracking pre-auth-disabled account hashes).',
        detections: [
            'Alert on Kerberos ticket requests with non-standard encryption types (RC4 / DES) where AES256 is baseline',
            'Monitor Event ID 4768 (TGT request) and 4769 (TGS request) for anomalous patterns',
            'Detect bulk TGS requests for multiple SPNs from a single source (Kerberoasting)',
            'Alert on TGTs with lifetime > 10 hours (possible Golden Ticket)',
            'Monitor for AS-REQ without pre-authentication (Event ID 4768 with Pre-Authentication type 0)'
        ],
        mitigations: [
            'M1041 — Encrypt Sensitive Information: require AES256 Kerberos encryption; remove RC4 support',
            'M1026 — Privileged Account Management: add all privileged accounts to Protected Users group',
            'M1027 — Password Policies: rotate KRBTGT twice after compromise; enforce 25+ char service account passwords',
            'M1028 — Operating System Configuration: enable Kerberos armoring (FAST)',
            'M1047 — Audit: audit accounts with Do not require Kerberos preauthentication enabled'
        ],
        prevalence: 'very-high',
        url: 'https://attack.mitre.org/techniques/T1558/',
        adRelevant: true
    },
    {
        id: 'T1558.003',
        name: 'Steal or Forge Kerberos Tickets: Kerberoasting',
        parentId: 'T1558',
        tactic: 'Credential Access',
        description: 'Adversaries request Kerberos service tickets (TGS) for accounts with Service Principal Names (SPNs) and attempt to crack the ticket offline using the service account\'s NTLM hash. Any authenticated domain user can request a TGS for any registered SPN.',
        detections: [
            'Alert on Event ID 4769 (TGS request) with encryption type 0x17 (RC4-HMAC) for user accounts',
            'Detect bulk TGS requests for multiple SPNs from a single source IP within minutes',
            'Monitor for Rubeus.exe / GetUserSPNs.py process execution via EDR/command-line telemetry',
            'Correlate SPN TGS requests with subsequent offline cracking tool execution or outbound network',
            'Alert on TGS requests for SPNs registered to accounts with adminCount=1'
        ],
        mitigations: [
            'M1027 — Password Policies: enforce 25+ character random passwords or use gMSA for all SPN accounts',
            'M1026 — Privileged Account Management: remove unnecessary SPNs; audit SPN registrations quarterly',
            'M1041 — Encrypt Sensitive Information: ensure service accounts use AES256 Kerberos; remove RC4',
            'M1028 — Operating System Configuration: add kerberoastable service accounts to Protected Users group',
            'M1018 — User Account Management: use Group Managed Service Accounts (gMSA) to eliminate static passwords'
        ],
        prevalence: 'very-high',
        url: 'https://attack.mitre.org/techniques/T1558/003/',
        adRelevant: true
    },
    // ===========================================================================
    // T1563 — Remote Service Session Hijacking
    // ===========================================================================
    {
        id: 'T1563',
        name: 'Remote Service Session Hijacking',
        tactic: 'Lateral Movement',
        description: 'Adversaries steal or hijack existing active remote sessions (RDP, SSH) to gain access to hosts where privileged users are already authenticated. Unlike credential theft, this requires no knowledge of the user\'s password.',
        detections: [
            'Alert on tscon.exe / rdpsap.exe process execution not initiated by the session owner',
            'Monitor for RDP session shadowing (shadow connection requests) from non-IT accounts',
            'Alert on Session ID changes associated with an account without a corresponding new logon event',
            'Detect Event ID 4778 (Session reconnected) where the session source IP differs from the initial logon IP',
            'Correlate active sessions (qwinsta) with simultaneous authentication from multiple source IPs'
        ],
        mitigations: [
            'M1026 — Privileged Account Management: enforce Session Timeout policies (≤15 min idle)',
            'M1035 — Limit Access to Resource Over Network: restrict RDP access to PAW workstations only',
            'M1030 — Network Segmentation: block direct RDP to DCs; route through jump servers',
            'M1018 — User Account Management: enforce single-session policies for tier-0 admins',
            'M1032 — Multi-factor Authentication: enforce MFA for all RDP connections'
        ],
        prevalence: 'medium',
        url: 'https://attack.mitre.org/techniques/T1563/',
        adRelevant: true
    },
    {
        id: 'T1563.001',
        name: 'Remote Service Session Hijacking: SSH Hijacking',
        parentId: 'T1563',
        tactic: 'Lateral Movement',
        description: 'Adversaries hijack SSH sessions on Linux/macOS systems to gain access to already-authenticated sessions. This is relevant in AD environments with UNIX Integration (SSSD) or Linux DCs.',
        detections: [
            'Alert on SSH agent socket access by processes other than the SSH client',
            'Monitor /proc/*/fd for file descriptors pointing to SSH agent sockets from unexpected processes',
            'Detect LD_PRELOAD or ptrace on SSH processes'
        ],
        mitigations: [
            'M1026 — Privileged Account Management: disable SSH agent forwarding for privileged accounts',
            'M1022 — Restrict File and Directory Permissions: set 0700 on SSH agent sockets',
            'M1047 — Audit: enable auditd rules for SSH socket access'
        ],
        prevalence: 'low',
        url: 'https://attack.mitre.org/techniques/T1563/001/',
        adRelevant: false
    },
    {
        id: 'T1563.002',
        name: 'Remote Service Session Hijacking: RDP Hijacking',
        parentId: 'T1563',
        tactic: 'Lateral Movement',
        description: 'Adversaries with SYSTEM access use tscon.exe to take over existing disconnected RDP sessions without needing the user\'s password. If a Domain Admin has a disconnected session on any server, SYSTEM-level access to that server leads to domain compromise.',
        detections: [
            'Alert on tscon.exe execution from non-standard user or parent process',
            'Monitor Event ID 4778 (session reconnect) where the connecting source IP is unexpected',
            'Detect qwinsta or query session commands from non-admin accounts',
            'Alert on winlogon.exe launching cmd.exe or PowerShell in a disconnected session context'
        ],
        mitigations: [
            'M1026 — Privileged Account Management: enforce no disconnected admin sessions on servers',
            'M1035 — Limit Access to Resource Over Network: restrict RDP access to PAW hosts via firewall',
            'M1018 — User Account Management: enforce session timeouts of ≤5 minutes for privileged accounts',
            'M1030 — Network Segmentation: block direct RDP from endpoints to DCs; require jump server'
        ],
        prevalence: 'medium',
        url: 'https://attack.mitre.org/techniques/T1563/002/',
        adRelevant: true
    },
    // ===========================================================================
    // T1566 — Phishing (Initial Access)
    // ===========================================================================
    {
        id: 'T1566',
        name: 'Phishing',
        tactic: 'Initial Access',
        description: 'Adversaries send phishing messages to gain initial access. In enterprise environments this includes spear-phishing emails with malicious attachments or links, and voice phishing (vishing). Used to obtain credentials or execute malicious code on user workstations.',
        detections: [
            'Deploy email gateway with URL detonation and attachment sandboxing',
            'Alert on macro-enabled Office documents received from external senders',
            'Monitor for process spawning by Outlook.exe, Thunderbird.exe, or browser processes',
            'Alert on DNS lookups for newly registered domains from user workstations after email receipt',
            'Deploy phishing simulation program and track click rates for targeted training'
        ],
        mitigations: [
            'M1049 — Antivirus/Antimalware: deploy email security gateway with attachment sandboxing',
            'M1017 — User Training: quarterly phishing awareness training with simulated campaigns',
            'M1054 — Software Configuration: disable Office macros from the internet; enforce Attack Surface Reduction rules',
            'M1032 — Multi-factor Authentication: phishing-resistant MFA (FIDO2) reduces credential-phishing impact',
            'M1021 — Restrict Web-Based Content: block access to untrusted file-sharing / credential-harvest domains'
        ],
        prevalence: 'very-high',
        url: 'https://attack.mitre.org/techniques/T1566/',
        adRelevant: false
    },
    // ===========================================================================
    // T1649 — Steal or Forge Authentication Certificates (AD CS)
    // ===========================================================================
    {
        id: 'T1649',
        name: 'Steal or Forge Authentication Certificates',
        tactic: 'Credential Access',
        description: 'Adversaries steal or forge authentication certificates from Active Directory Certificate Services (AD CS) infrastructure. ESC1–ESC8 attack classes exploit misconfigured certificate templates, web enrollment endpoints, and CA ACLs to obtain certificates that authenticate as any domain principal, including Domain Admins and the domain itself.',
        detections: [
            'Alert on certificate enrollment for accounts other than the requester (ESC1 — enrollee-supplied SAN)',
            'Monitor Event ID 4886 (Certificate Request) and Event ID 4887 (Certificate Issued) for unusual enrollees',
            'Alert on certificate requests with Subject Alternative Name containing Domain Admin or computer account names',
            'Detect Certify.exe / Certipy execution via EDR telemetry and command-line monitoring',
            'Monitor for PKINIT authentication (AS-REQ with PA-PK-AS-REP) from unexpected accounts or workstations',
            'Alert on web enrollment (certsrv) access from machine accounts (DC$) — potential ESC8 relay'
        ],
        mitigations: [
            'M1042 — Disable or Remove Feature or Program: disable enrollee-supplied SAN on all certificate templates',
            'M1054 — Software Configuration: require CA Manager approval for certificate issuance on sensitive templates',
            'M1047 — Audit: run Certify/Certipy audit against all CAs quarterly; alert on new vulnerable templates',
            'M1037 — Filter Network Traffic: enable Extended Protection for Authentication on AD CS web enrollment',
            'M1026 — Privileged Account Management: restrict certificate template modification to PKI Admin role',
            'M1028 — Operating System Configuration: enforce HTTPS with channel binding on certsrv; disable HTTP enrollment'
        ],
        prevalence: 'very-high',
        url: 'https://attack.mitre.org/techniques/T1649/',
        adRelevant: true
    },
    {
        id: 'T1087',
        name: 'Account Discovery',
        tactic: 'Discovery',
        description: 'Adversaries attempt to get a list of local system or domain accounts to identify potential targets and pathways.',
        detections: [
            'Monitor for query filters searching user account objects.'
        ],
        mitigations: [
            'M1026 — Privileged Account Management: Enforce least privilege for AD queries.'
        ],
        prevalence: 'high',
        url: 'https://attack.mitre.org/techniques/T1087/',
        adRelevant: true
    },
    {
        id: 'T1087.002',
        name: 'Account Discovery: Domain Account Discovery',
        parentId: 'T1087',
        tactic: 'Discovery',
        description: 'Adversaries attempt to find domain user accounts to identify potential targets or understand domain layout.',
        detections: [
            'Monitor for LDAP queries with filters querying user objects, such as (objectClass=user).',
            'Alert on rapid, sequential LDAP queries against the Domain Controller from non-standard systems.'
        ],
        mitigations: [
            'M1026 — Privileged Account Management: Restrict access to query LDAP to authorized administrators.',
            'M1018 — User Account Management: Enforce least privilege for AD queries.'
        ],
        prevalence: 'high',
        url: 'https://attack.mitre.org/techniques/T1087/002/',
        adRelevant: true
    },
    {
        id: 'T1069',
        name: 'Permission Groups Discovery',
        tactic: 'Discovery',
        description: 'Adversaries attempt to find permission groups and their memberships to identify privileged targets.',
        detections: [
            'Monitor for LDAP queries with filters querying group objects.'
        ],
        mitigations: [
            'M1026 — Privileged Account Management: Restrict group membership visibility.'
        ],
        prevalence: 'high',
        url: 'https://attack.mitre.org/techniques/T1069/',
        adRelevant: true
    },
    {
        id: 'T1069.002',
        name: 'Permission Groups Discovery: Domain Groups',
        parentId: 'T1069',
        tactic: 'Discovery',
        description: 'Adversaries attempt to find permission groups and their memberships in domain environments to identify privileged targets.',
        detections: [
            'Monitor for LDAP queries with filters querying group objects, such as (objectClass=group).',
            'Alert on querying sensitive groups like Domain Admins.'
        ],
        mitigations: [
            'M1026 — Privileged Account Management: Restrict group membership visibility if possible.',
            'M1018 — User Account Management: Audit group enumeration.'
        ],
        prevalence: 'high',
        url: 'https://attack.mitre.org/techniques/T1069/002/',
        adRelevant: true
    },
    {
        id: 'T1018',
        name: 'Remote System Discovery',
        tactic: 'Discovery',
        description: 'Adversaries attempt to discover remote systems on the network, such as Domain Controllers, file servers, or database servers.',
        detections: [
            'Monitor for LDAP queries searching for computer objects.',
            'Detect scanning of ports 135, 445, 389.'
        ],
        mitigations: [
            'M1030 — Network Segmentation: Restrict access to Domain Controllers.',
            'M1037 — Filter Network Traffic: Enforce host firewalls to block discovery.'
        ],
        prevalence: 'high',
        url: 'https://attack.mitre.org/techniques/T1018/',
        adRelevant: true
    },
    {
        id: 'T1482',
        name: 'Domain Trust Discovery',
        tactic: 'Discovery',
        description: 'Adversaries attempt to find domain trusts to understand path options for cross-domain lateral movement.',
        detections: [
            'Monitor for trust-query commands like nltest /domain_trusts or LDAP queries for trustedDomain objects.',
            'Detect Adfind or BloodHound trust queries.'
        ],
        mitigations: [
            'M1026 — Privileged Account Management: Enforce least privilege.',
            'M1030 — Network Segmentation: Block cross-trust communication.'
        ],
        prevalence: 'high',
        url: 'https://attack.mitre.org/techniques/T1482/',
        adRelevant: true
    }
];
//# sourceMappingURL=technique-catalogue.js.map