import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createRouter } from "@tanstack/react-router";
import { createTRPCQueryUtils } from "@trpc/react-query";
import type { AppRouter } from "~/compat/trpc-types";
import { api, links } from "~/utils/api";
import { routeTree } from "./routeTree.gen";

export function getRouter() {
	const queryClient = new QueryClient({
		defaultOptions: {
			// Without it, what a loader just fetched is refetched as soon as the component mounts.
			queries: { staleTime: 5000 },
		},
	});
	const trpcClient = api.createClient({ links });
	const trpc = createTRPCQueryUtils({ queryClient, client: trpcClient });

	const router = createRouter({
		routeTree,
		context: { queryClient, trpc },
		scrollRestoration: true,
		defaultPreload: "intent",
		Wrap: ({ children }) => (
			<QueryClientProvider client={queryClient}>
				<api.Provider client={trpcClient} queryClient={queryClient}>
					{children}
				</api.Provider>
			</QueryClientProvider>
		),
	});

	return router;
}

export type RouterContext = {
	queryClient: QueryClient;
	trpc: any;
};

declare module "@tanstack/react-router" {
	interface Register {
		router: ReturnType<typeof getRouter>;
	}
}
