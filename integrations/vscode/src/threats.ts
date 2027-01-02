import { z } from 'zod';

import type { WorkspaceRepo } from './workspace';

// Threat investigations (`nullify threat list`) and pentest scans
// (`nullify pentest list-pentest-scans`), read for the Threats view.

export const ThreatSchema = z.object({
  id: z.string().optional().catch(undefined),
  status: z.string().catch(''),
  generalInfo: z
    .object({
      title: z.string().optional().catch(undefined),
      description: z.string().optional().catch(undefined),
      severity: z.string().optional().catch(undefined),
    })
    .optional()
    .catch(undefined),
  clientImpact: z
    .object({
      affectedRepos: z
        .array(
          z.object({
            repositoryName: z.string().optional().catch(undefined),
            repositoryOwner: z.string().optional().catch(undefined),
          }),
        )
        .nullable()
        .optional()
        .catch(undefined),
    })
    .optional()
    .catch(undefined),
});

export const ScanSchema = z.object({
  id: z.string(),
  appName: z.string().optional().catch(undefined),
  status: z.string().catch(''),
  startTime: z.string().optional().catch(undefined),
  reportFindingsCount: z.number().optional().catch(undefined),
});

export type Threat = z.infer<typeof ThreatSchema>;
export type Scan = z.infer<typeof ScanSchema>;

export function parseThreats(data: unknown, max: number): Threat[] {
  const rows = z
    .object({
      threatInvestigations: z.array(z.unknown()).nullable().optional(),
    })
    .parse(data);
  return (rows.threatInvestigations ?? [])
    .slice(0, max)
    .map((t) => ThreatSchema.safeParse(t))
    .flatMap((t) => (t.success ? [t.data] : []));
}

export function parseScans(data: unknown, max: number): Scan[] {
  const rows = z
    .object({ scans: z.array(z.unknown()).nullable().optional() })
    .parse(data);
  return (rows.scans ?? [])
    .slice(0, max)
    .map((x) => ScanSchema.safeParse(x))
    .flatMap((x) => (x.success ? [x.data] : []));
}

// threatAffects reports whether a threat investigation lists the repository.
export function threatAffects(threat: Threat, repo: WorkspaceRepo): boolean {
  return (threat.clientImpact?.affectedRepos ?? []).some((r) => {
    const name = (r.repositoryName ?? '').toLowerCase();
    const owner = (r.repositoryOwner ?? '').toLowerCase();
    return (
      name !== '' &&
      (name === repo.ownerRepo.toLowerCase() ||
        (name === repo.repo.toLowerCase() &&
          (owner === '' || owner === repo.owner.toLowerCase())))
    );
  });
}
