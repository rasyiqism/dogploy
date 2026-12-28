import { useTheme } from "next-themes";
import { useId } from "react";
import { cn } from "~/lib/utils";

interface Props {
	className?: string;
	logoUrl?: string;
	logoLightUrl?: string;
}

export const Logo = ({
	className = "size-8",
	logoUrl,
	logoLightUrl,
}: Props) => {
	const gradId = useId();
	const { resolvedTheme: theme, forcedTheme } = useTheme();
	const resolvedTheme = forcedTheme ?? theme;
	const effectiveUrl =
		resolvedTheme === "light" && logoLightUrl ? logoLightUrl : logoUrl;

	if (effectiveUrl) {
		return (
			<img
				src={effectiveUrl}
				alt="Dogploy Logo"
				className={cn(className, "object-contain rounded-md")}
			/>
		);
	}

	return (
		<svg
			xmlns="http://www.w3.org/2000/svg"
			viewBox="0 0 36 36"
			fill="none"
			className={className}
			aria-hidden="true"
		>
			<defs>
				<linearGradient id={gradId} x1="0" y1="0" x2="36" y2="36" gradientUnits="userSpaceOnUse">
					<stop offset="0%" stopColor="#E86C32" />
					<stop offset="100%" stopColor="#B84214" />
				</linearGradient>
			</defs>
			<rect width="36" height="36" rx="9" fill={`url(#${gradId})`} />
			<rect
				x="0.75"
				y="0.75"
				width="34.5"
				height="34.5"
				rx="8.25"
				stroke="rgba(255,255,255,0.22)"
				strokeWidth="1.5"
			/>
			<path
				d="M11 7.5 8 15.5l1.5 7.5c.8 3.6 4.4 6.2 8.5 6.2s7.7-2.6 8.5-6.2L28 15.5l-3-8-4.2 3.8a11 11 0 0 0-5.6 0L11 7.5Z"
				fill="#FFFFFF"
			/>
			<path d="M11.6 10.6 10.2 14.4l2.7-1.7-1.3-2.1Z" fill="#D95D24" opacity="0.3" />
			<path d="M24.4 10.6 25.8 14.4l-2.7-1.7 1.3-2.1Z" fill="#D95D24" opacity="0.3" />
			<circle cx="14.2" cy="18.2" r="1.45" fill="#171A22" />
			<circle cx="21.8" cy="18.2" r="1.45" fill="#171A22" />
			<path
				d="M15.4 22.1c0-.9 1.1-1.3 2.6-1.3s2.6.4 2.6 1.3c0 1.2-1.4 2.4-2.6 2.4s-2.6-1.2-2.6-2.4Z"
				fill="#171A22"
			/>
			<path
				d="M15.8 25.6c.8.6 1.5.9 2.2.9s1.4-.3 2.2-.9"
				stroke="#171A22"
				strokeWidth="1.25"
				strokeLinecap="round"
			/>
		</svg>
	);
};
