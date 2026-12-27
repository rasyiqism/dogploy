export const DOCUMENT_PROPS_ENDPOINT = "/api/__document-props";

export interface DocumentProps {
	appName: string | null;
	appDescription: string | null;
	ogImageUrl: string | null;
	faviconHref: string | null;
	faviconLightHref: string | null;
	customCss: string | null;
	baseUrl: string;
}
