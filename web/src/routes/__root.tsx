import {
	createRootRouteWithContext,
	Outlet,
	useRouterState,
} from "@tanstack/react-router";
import { ThemeProvider } from "next-themes";
import { type ReactNode, useEffect } from "react";
import { SearchCommand } from "~/components/dashboard/search-command";
import { ErrorPage } from "~/components/shared/error-page";
import { SensitiveActionDialog } from "~/components/shared/sensitive-action-dialog";
import { Toaster } from "~/components/ui/sonner";
import { TooltipProvider } from "~/components/ui/tooltip";
import { fetchDocumentProps } from "~/lib/api-fetch";
import type { DocumentProps } from "~/lib/endpoints";
import type { RouterContext } from "~/router";

const DEFAULT_DESCRIPTION =
	"The Open Source alternative to Netlify, Vercel, Heroku.";

const setMetaProperty = (property: string, content: string) => {
	let tag = document.querySelector<HTMLMetaElement>(
		`meta[property="${property}"]`,
	);
	if (!tag) {
		tag = document.createElement("meta");
		tag.setAttribute("property", property);
		document.head.appendChild(tag);
	}
	tag.setAttribute("content", content);
};

const applyDocumentHead = (props: DocumentProps | undefined) => {
	const title = props?.appName || "Dokploy";
	const description = props?.appDescription || DEFAULT_DESCRIPTION;
	let ogImage = props?.ogImageUrl || "/og.png";
	if (ogImage.startsWith("/") && props?.baseUrl) {
		ogImage = `${props.baseUrl}${ogImage}`;
	}
	const favicon = props?.faviconHref || "/icon.svg";

	document.title = title;
	setMetaProperty("og:title", title);
	setMetaProperty("og:description", description);
	setMetaProperty("og:image", ogImage);

	for (const el of document.querySelectorAll('link[rel="icon"]')) {
		el.remove();
	}
	if (props?.faviconLightHref) {
		const darkIcon = document.createElement("link");
		darkIcon.rel = "icon";
		darkIcon.href = favicon;
		darkIcon.media = "(prefers-color-scheme: dark)";
		document.head.appendChild(darkIcon);

		const lightIcon = document.createElement("link");
		lightIcon.rel = "icon";
		lightIcon.href = props.faviconLightHref;
		lightIcon.media = "(prefers-color-scheme: light)";
		document.head.appendChild(lightIcon);
	} else {
		const icon = document.createElement("link");
		icon.rel = "icon";
		icon.href = favicon;
		document.head.appendChild(icon);
	}
};

const NavigationProgress = () => {
	const loading = useRouterState({ select: (s) => s.status === "pending" });
	if (!loading) return null;
	return (
		<div className="fixed inset-x-0 top-0 z-[9999] h-[3px] animate-pulse bg-blue-600 dark:bg-blue-400" />
	);
};

const Providers = ({ children }: { children: ReactNode }) => {
	return (
		<TooltipProvider>
			<ThemeProvider
				attribute="class"
				defaultTheme="dark"
				enableSystem
				disableTransitionOnChange
			>
				<NavigationProgress />
				<Toaster />
				<SearchCommand />
				<SensitiveActionDialog />
				{children}
			</ThemeProvider>
		</TooltipProvider>
	);
};

const RootComponent = () => {
	const props = Route.useLoaderData();

	useEffect(() => {
		applyDocumentHead(props);
	}, [props]);

	return (
		<Providers>
			<Outlet />
		</Providers>
	);
};

export const Route = createRootRouteWithContext<RouterContext>()({
	validateSearch: (
		search: Record<string, unknown>,
	): { signup?: string; subscription?: string; tier?: string } => ({
		signup: typeof search.signup === "string" ? search.signup : undefined,
		subscription:
			typeof search.subscription === "string" ? search.subscription : undefined,
		tier: search.tier === undefined ? undefined : String(search.tier),
	}),
	loader: async () => {
		try {
			return await fetchDocumentProps();
		} catch {
			return undefined;
		}
	},
	shouldReload: false,
	component: RootComponent,
	notFoundComponent: () => <ErrorPage statusCode={404} />,
	errorComponent: ({ error, reset }) => (
		<ErrorPage statusCode={500} error={error} onRetry={reset} />
	),
});
