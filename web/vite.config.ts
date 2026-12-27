import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import { tanstackRouter } from "@tanstack/router-plugin/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const rootDir = import.meta.dirname;

export default defineConfig({
	plugins: [
		tanstackRouter({
			target: "react",
			autoCodeSplitting: true,
		}),
		react(),
		tailwindcss(),
	],
	resolve: {
		dedupe: ["@tanstack/react-query", "@tanstack/query-core"],
		alias: [
			{ find: /^~\//, replacement: `${path.join(rootDir, "src")}/` },
			{
				find: /^@\/components\//,
				replacement: `${path.join(rootDir, "src/components")}/`,
			},
			{
				find: /^@\/lib\//,
				replacement: `${path.join(rootDir, "src/lib")}/`,
			},
			{
				find: /^@\/utils\//,
				replacement: `${path.join(rootDir, "src/utils")}/`,
			},
			{
				find: /^@\/server\//,
				replacement: `${path.join(rootDir, "src/compat/server")}/`,
			},
			{
				find: /^@dokploy\/server$/,
				replacement: path.join(rootDir, "src/compat/dokploy-server/index.ts"),
			},
			{
				find: /^@dokploy\/server\//,
				replacement: `${path.join(rootDir, "src/compat/dokploy-server")}/`,
			},
			{ find: /^@\//, replacement: `${rootDir}/` },
		],
	},
	optimizeDeps: {
		include: [
			"better-auth/client",
			"better-auth/react",
			"better-auth/client/plugins",
			"@tanstack/react-router",
			"@xterm/xterm",
			"@xterm/addon-attach",
			"@xterm/addon-clipboard",
			"xterm-addon-fit",
		],
	},
	server: {
		proxy: {
			"/api": "http://127.0.0.1:3000",
		},
	},
	build: {
		outDir: "dist",
		emptyOutDir: true,
	},
});
