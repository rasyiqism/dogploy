import { createFileRoute, redirect } from "@tanstack/react-router";
import { useEffect } from "react";
import { ImpersonationBar } from "~/components/dashboard/impersonation/impersonation-bar";
import {
	clearOnboardingActive,
	isOnboardingActive,
	markOnboardingActive,
} from "~/components/dashboard/onboarding/onboarding-lock";
import { OnboardingWizard } from "~/components/dashboard/onboarding/onboarding-wizard";
import { api } from "~/utils/api";

export const Route = createFileRoute("/onboarding")({
	ssr: false,
	validateSearch: (
		search: Record<string, unknown>,
	): {
		onboarding?: string;
		signup?: string;
		error?: string;
	} => ({
		onboarding:
			typeof search.onboarding === "string" ? search.onboarding : undefined,
		signup: typeof search.signup === "string" ? search.signup : undefined,
		error: typeof search.error === "string" ? search.error : undefined,
	}),
	beforeLoad: async ({ context, search }) => {
		const session = await context.trpc.user.session.fetch().catch(() => null);
		if (!session) {
			throw redirect({
				to: "/",
				search: search.error ? { error: search.error } : {},
			});
		}
		const currentUser = await context.trpc.user.get.fetch().catch(() => null);
		if (currentUser?.signInBlock) {
			throw redirect({ to: "/sign-in-requirement" });
		}
		const status = await context.trpc.project.onboardingStatus
			.fetch()
			.catch(() => null);
		if (
			!search.onboarding &&
			!isOnboardingActive() &&
			!status?.shouldShowOnboarding
		) {
			throw redirect({ to: "/projects" });
		}
	},
	loader: async ({ context }) => {
		await context.trpc.user.get.prefetch();
	},
	component: Onboarding,
});

function Onboarding() {
	const { data } = api.project.onboardingStatus.useQuery();
	const { data: haveRootAccess } = api.user.haveRootAccess.useQuery();
	const utils = api.useUtils();
	const { mutateAsync: completeOnboarding } =
		api.project.completeOnboarding.useMutation();

	useEffect(() => {
		if (data && (isOnboardingActive() || data.shouldShowOnboarding)) {
			markOnboardingActive();
		}
	}, [data]);

	const closeWizard = async () => {
		await completeOnboarding();
		await utils.project.onboardingStatus.invalidate();
		clearOnboardingActive();
	};

	if (!data) return null;

	return (
		<>
			<OnboardingWizard onClose={closeWizard} />
			{haveRootAccess === true && <ImpersonationBar />}
		</>
	);
}
