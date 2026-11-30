import { MitreTechnique } from './security-types';

export const MITRE_CATALOG: Record<string, Omit<MitreTechnique, 'supportingEventIds' | 'confidenceStatus'>> = {
  T1110: {
    techniqueId: 'T1110',
    techniqueName: 'Brute Force: Password Spraying',
    tactic: 'Credential Access',
    description: 'Adversaries may use brute-force techniques to guess authentication credentials by cycling through candidate passwords.',
  },
  T1078: {
    techniqueId: 'T1078',
    techniqueName: 'Valid Accounts: Local or Domain Accounts',
    tactic: 'Initial Access / Defense Evasion',
    description: 'Adversaries may obtain and abuse credentials of existing legitimate accounts to gain access and evade detection.',
  },
  T1098: {
    techniqueId: 'T1098',
    techniqueName: 'Account Manipulation: Privileged Group Assignment',
    tactic: 'Persistence / Privilege Escalation',
    description: 'Adversaries may manipulate existing accounts to maintain persistent access or grant administrative privileges.',
  },
  'T1098.007': {
    techniqueId: 'T1098.007',
    techniqueName: 'Account Manipulation: Privileged Group Modification',
    tactic: 'Persistence / Privilege Escalation',
    description: 'Adversaries may modify group memberships to assign high-privilege access (such as Domain Admins) to compromised user accounts.',
  },
  T1003: {
    techniqueId: 'T1003.001',
    techniqueName: 'OS Credential Dumping: LSASS Memory',
    tactic: 'Credential Access',
    description: 'Adversaries may attempt to dump memory from the Local Security Authority Subsystem Service (LSASS) to harvest plaintext credentials or Kerberos tickets.',
  },
  T1059: {
    techniqueId: 'T1059.001',
    techniqueName: 'Command and Scripting: PowerShell',
    tactic: 'Execution',
    description: 'Adversaries may execute obfuscated PowerShell scripts and commands to download secondary stages or perform discovery.',
  },
  T1071: {
    techniqueId: 'T1071.001',
    techniqueName: 'Application Layer Protocol: Web Protocols',
    tactic: 'Command and Control',
    description: 'Adversaries may communicate using standard HTTP/HTTPS channels to beacon back to external C2 infrastructure.',
  },
  T1490: {
    techniqueId: 'T1490',
    techniqueName: 'Inhibit System Recovery: Volume Shadow Copy Deletion',
    tactic: 'Impact',
    description: 'Adversaries may purge volume shadow copies or backup storage to prevent post-incident system restoration.',
  },
  T1486: {
    techniqueId: 'T1486',
    techniqueName: 'Data Encrypted for Impact',
    tactic: 'Impact',
    description: 'Adversaries may encrypt local or network-shared files to disrupt operational availability.',
  },
  T1046: {
    techniqueId: 'T1046',
    techniqueName: 'Network Service Discovery: Port Scan',
    tactic: 'Discovery',
    description: 'Adversaries may conduct active port scanning sweeps to discover open remote services across subnets.',
  },
};

/**
 * Maps an alert or detection rule to a suspected MITRE ATT&CK technique object
 */
export function mapToMitre(
  techniqueKey: string,
  supportingEventIds: string[] = []
): MitreTechnique {
  const base = MITRE_CATALOG[techniqueKey] || {
    techniqueId: techniqueKey,
    techniqueName: 'Suspected Cyber Attack Technique',
    tactic: 'Adversary Technique',
    description: 'Observed telemetry signature aligns with known adversary Tactics, Techniques, and Procedures (TTPs).',
  };

  return {
    ...base,
    supportingEventIds,
    confidenceStatus: 'Suspected',
  };
}
