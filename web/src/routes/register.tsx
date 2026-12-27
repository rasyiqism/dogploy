import {
	STRONG_PASSWORD_MESSAGE,
	STRONG_PASSWORD_REGEX,
} from "@dokploy/server/utils/password-validation";
import { standardSchemaResolver as zodResolver } from "@hookform/resolvers/standard-schema";
import { useQueryClient } from "@tanstack/react-query";
import { createFileRoute, redirect, useNavigate } from "@tanstack/react-router";
import { UserPlus } from "lucide-react";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";
import {
	AuthError,
	OnboardingLayout,
} from "~/components/layouts/onboarding-layout";
import { Button } from "~/components/ui/button";
import {
	Form,
	FormControl,
	FormField,
	FormItem,
	FormLabel,
	FormMessage,
} from "~/components/ui/form";
import { Input } from "~/components/ui/input";
import { authClient } from "~/lib/auth-client";
import { validatePricingSearch } from "~/lib/pricing-selection";

const registerSchema = z
	.object({
		name: z.string().min(1, {
			message: "First name is required",
		}),
		lastName: z.string().min(1, {
			message: "Last name is required",
		}),
		email: z
			.string()
			.trim()
			.min(1, {
				message: "Email is required",
			})
			.email({
				message: "Email must be a valid email",
			}),
		password: z
			.string()
			.min(1, {
				message: "Password is required",
			})
			.regex(STRONG_PASSWORD_REGEX, STRONG_PASSWORD_MESSAGE),
		confirmPassword: z
			.string()
			.min(1, {
				message: "Password is required",
			})
			.refine(
				(confirmPassword) =>
					confirmPassword === "" || confirmPassword.length >= 8,
				{
					message: "Password must be at least 8 characters",
				},
			),
	})
	.refine((data) => data.password === data.confirmPassword, {
		message: "Passwords do not match",
		path: ["confirmPassword"],
	});

type Register = z.infer<typeof registerSchema>;

export const Route = createFileRoute("/register")({
	validateSearch: validatePricingSearch,
	beforeLoad: async ({ context }) => {
		if (await context.trpc.settings.isAdminPresent.fetch()) {
			throw redirect({ to: "/" });
		}
		return { isCloud: false };
	},
	loader: () => ({ isCloud: false }),
	component: Register,
});

function Register() {
	const navigate = useNavigate();
	const queryClient = useQueryClient();
	const [isError, setIsError] = useState(false);
	const [error, setError] = useState<string | null>(null);

	const form = useForm<Register>({
		defaultValues: {
			name: "",
			lastName: "",
			email: "",
			password: "",
			confirmPassword: "",
		},
		resolver: zodResolver(registerSchema),
	});

	useEffect(() => {
		form.reset();
	}, [form, form.reset, form.formState.isSubmitSuccessful]);

	const onSubmit = async (values: Register) => {
		const { error } = await authClient.signUp.email({
			email: values.email,
			password: values.password,
			name: values.name,
			lastName: values.lastName,
		});

		if (error) {
			setIsError(true);
			setError(error.message || "An error occurred");
		} else {
			toast.success("User registered successfully", {
				duration: 2000,
			});
			await queryClient.invalidateQueries({ refetchType: "none" });
			navigate({ to: "/" });
		}
	};
	const field = (
		name: keyof Register,
		label: string,
		props: React.ComponentProps<typeof Input> = {},
	) => (
		<FormField
			control={form.control}
			name={name}
			render={({ field }) => (
				<FormItem>
					<FormLabel>{label}</FormLabel>
					<FormControl>
						<Input {...props} {...field} />
					</FormControl>
					<FormMessage />
				</FormItem>
			)}
		/>
	);

	return (
		<OnboardingLayout
			title="Set up your server"
			description="Create the admin account for this instance."
			footer={
				<a
					href="https://dokploy.com/contact"
					target="_blank"
					rel="noreferrer"
				>
					Need help?
				</a>
			}
		>
			{isError && <AuthError>{error}</AuthError>}
			<Form {...form}>
				<form
					method="post"
					onSubmit={form.handleSubmit(onSubmit)}
					className="flex flex-col gap-4"
				>
					<div className="grid grid-cols-2 gap-3">
						{field("name", "First name", {
							placeholder: "John",
							autoComplete: "given-name",
						})}
						{field("lastName", "Last name", {
							placeholder: "Doe",
							autoComplete: "family-name",
						})}
					</div>
					{field("email", "Email", {
						placeholder: "you@example.com",
						autoComplete: "email",
					})}
					{field("password", "Password", {
						type: "password",
						autoComplete: "new-password",
					})}
					{field("confirmPassword", "Confirm password", {
						type: "password",
						autoComplete: "new-password",
					})}
					<Button
						type="submit"
						isLoading={form.formState.isSubmitting}
						className="w-full"
					>
						<UserPlus />
						Register
					</Button>
				</form>
			</Form>
		</OnboardingLayout>
	);
}
