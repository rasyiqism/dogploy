export type ServiceType =
	| "application"
	| "postgres"
	| "mysql"
	| "mariadb"
	| "mongo"
	| "redis"
	| "compose"
	| "libsql";

export const SANDBOX_TEMPLATE_NAMES = [
	"base",
	"alpine",
	"python",
	"node",
	"bun",
	"deno",
	"go",
	"rust",
	"ruby",
	"java",
	"php",
] as const;

export type SandboxTemplateName = (typeof SANDBOX_TEMPLATE_NAMES)[number];
