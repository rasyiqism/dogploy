export type AppRouter = any;

export type inferRouterInputs<_TRouter = AppRouter> = Record<string, any>;
export type inferRouterOutputs<_TRouter = AppRouter> = Record<string, any>;

export interface Observer<TValue, TError = unknown> {
	next: (value: TValue) => void;
	error: (err: TError) => void;
	complete: () => void;
}

export interface Unsubscribable {
	unsubscribe: () => void;
}

export interface Observable<TValue, TError = unknown> {
	subscribe: (observer: Partial<Observer<TValue, TError>>) => Unsubscribable;
}

/**
 * Browser-safe observable matching `@trpc/server/observable` for custom tRPC links
 * without pulling `@trpc/server` into the frontend bundle.
 */
export function observable<TValue, TError = unknown>(
	subscribe: (
		observer: Observer<TValue, TError>,
	) => (() => void) | Unsubscribable | undefined,
): Observable<TValue, TError> {
	return {
		subscribe(partial) {
			let closed = false;
			let teardown: (() => void) | Unsubscribable | undefined;
			const observer: Observer<TValue, TError> = {
				next(value) {
					if (!closed) partial.next?.(value);
				},
				error(err) {
					if (!closed) {
						closed = true;
						partial.error?.(err);
					}
				},
				complete() {
					if (!closed) {
						closed = true;
						partial.complete?.();
					}
				},
			};
			teardown = subscribe(observer);
			return {
				unsubscribe() {
					if (closed) return;
					closed = true;
					if (typeof teardown === "function") {
						teardown();
					} else {
						teardown?.unsubscribe();
					}
				},
			};
		},
	};
}
