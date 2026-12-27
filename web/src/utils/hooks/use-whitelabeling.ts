export interface WhitelabelingConfig {
	appName?: string | null;
	appDescription?: string | null;
	logoUrl?: string | null;
	logoLightUrl?: string | null;
	favicon?: string | null;
	customCss?: string | null;
	loginLogoUrl?: string | null;
	loginLogoLightUrl?: string | null;
	supportUrl?: string | null;
	supportEmail?: string | null;
	docsUrl?: string | null;
	errorPageTitle?: string | null;
	errorPageDescription?: string | null;
	metaTitle?: string | null;
	footerText?: string | null;
	passwordResetGuide?: string | null;
}

const DEFAULT_RESULT = {
	config: null as WhitelabelingConfig | null,
	data: null as WhitelabelingConfig | null,
	isLoading: false,
	isPending: false,
	isError: false,
	error: null,
	refetch: async () => ({ data: null as WhitelabelingConfig | null }),
};

/**
 * OSS fallback: always returns default Dokploy branding (Phase 5 handles visual/brand restyle).
 */
export function useWhitelabeling() {
	return DEFAULT_RESULT;
}

export function useWhitelabelingPublic() {
	return DEFAULT_RESULT;
}
