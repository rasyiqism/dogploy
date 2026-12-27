const envFlag = (value: string | boolean | undefined, fallback: boolean) => {
	if (typeof value === "boolean") return value;
	if (value === "true" || value === "1") return true;
	if (value === "false" || value === "0") return false;
	return fallback;
};

const phase2 = envFlag(import.meta.env.VITE_DOGPLOY_PHASE_2, false);
const phase3 = envFlag(import.meta.env.VITE_DOGPLOY_PHASE_3, false);
const phase4 = envFlag(import.meta.env.VITE_DOGPLOY_PHASE_4, false);

export const PHASE_FLAGS = {
	/** Phase 2: Managed databases, database/volume backups, S3 destinations, cron schedules. */
	managedDatabases: phase2,
	backups: phase2,
	schedules: phase2,
	/** Phase 3: Preview deployments, full notifications, DNS/telemetry/vault providers. */
	previews: phase3,
	notifications: phase3,
	dnsProviders: phase3,
	telemetryProviders: phase3,
	vaultProviders: phase3,
	/** Phase 4: Multi-node cluster/swarm UI, AI, MCP, OpenAPI swagger, sandboxes. */
	clusterSwarm: phase4,
	ai: phase4,
	sandboxes: phase4,
	swagger: phase4,
} as const;
