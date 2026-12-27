import {
	createWSClient,
	httpBatchStreamLink,
	httpLink,
	splitLink,
	TRPCClientError,
	type TRPCLink,
	wsLink,
} from "@trpc/client";
import { createTRPCReact } from "@trpc/react-query";
import superjson from "superjson";
import {
	type AppRouter,
	type inferRouterInputs,
	type inferRouterOutputs,
	observable,
} from "~/compat/trpc-types";
import { isDemoReadOnlyError } from "~/lib/demo";
import { onDemoBlocked } from "~/lib/demo-notice";
import {
	isSensitiveVerificationError,
	requestSensitiveVerification,
	VERIFICATION_CANCELLED_MESSAGE,
} from "~/lib/sensitive-action";
import {
	isSignInRequirementError,
	SIGN_IN_REQUIREMENT_PATH,
} from "~/lib/sign-in-requirement";

const getWsUrl = () => {
	const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
	return `${protocol}//${window.location.host}/drawer-logs`;
};

let wsClientSingleton: ReturnType<typeof createWSClient> | null = null;

const getOrCreateWSClient = () => {
	if (!wsClientSingleton) {
		wsClientSingleton = createWSClient({
			url: getWsUrl(),
			lazy: { enabled: true, closeMs: 3000 },
			retryDelayMs: () => 3000,
		});
	}

	return wsClientSingleton;
};

// Custom link because retryLink's callback is sync and can't wait for the verification dialog.
const sensitiveActionLink: TRPCLink<AppRouter> =
	() =>
	({ next, op }) =>
		observable((observer) => {
			let closed = false;
			let subscription = next(op).subscribe({
				next: (value) => observer.next(value),
				complete: () => observer.complete(),
				error: async (error) => {
					if (
						op.type === "subscription" ||
						!isSensitiveVerificationError(error)
					) {
						observer.error(error);
						return;
					}
					const verified = await requestSensitiveVerification();
					if (closed) return;
					if (!verified) {
						observer.error(
							TRPCClientError.from(new Error(VERIFICATION_CANCELLED_MESSAGE)),
						);
						return;
					}
					subscription = next(op).subscribe(observer);
				},
			});
			return () => {
				closed = true;
				subscription.unsubscribe();
			};
		}) as any;

const signInRequirementLink: TRPCLink<AppRouter> =
	() =>
	({ next, op }) =>
		observable((observer) =>
			next(op).subscribe({
				next: (value) => observer.next(value),
				complete: () => observer.complete(),
				error: (error) => {
					if (
						isSignInRequirementError(error) &&
						window.location.pathname !== SIGN_IN_REQUIREMENT_PATH
					) {
						window.location.assign(SIGN_IN_REQUIREMENT_PATH);
					}
					observer.error(error);
				},
			}),
		) as any;

const demoReadOnlyLink: TRPCLink<AppRouter> =
	() =>
	({ next, op }) =>
		observable((observer) =>
			next(op).subscribe({
				next: (value) => observer.next(value),
				complete: () => observer.complete(),
				error: (error) => {
					if (isDemoReadOnlyError(error)) onDemoBlocked();
					observer.error(error);
				},
			}),
		) as any;

export const links = [
	demoReadOnlyLink,
	signInRequirementLink,
	sensitiveActionLink,
	splitLink({
		condition: (op) => op.type === "subscription",
		true: wsLink({
			client: getOrCreateWSClient(),
			transformer: superjson,
		}),
		false: splitLink({
			condition: (op) =>
				op.input instanceof FormData || op.context.skipBatch === true,
			true: httpLink({
				url: "/api/trpc",
				transformer: superjson,
			}),
			false: httpBatchStreamLink({
				url: "/api/trpc",
				transformer: superjson,
			}),
		}),
	}),
];

export const api: any = createTRPCReact<AppRouter>();

export type RouterInputs = inferRouterInputs<AppRouter>;
export type RouterOutputs = inferRouterOutputs<AppRouter>;
