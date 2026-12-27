import { createFileRoute, redirect } from "@tanstack/react-router";
import { ShowDnsZones } from "~/components/dashboard/settings/dns/show-dns-zones";
import { SettingsView } from "~/components/dashboard/settings/settings-view";
import { PHASE_FLAGS } from "~/lib/phase-flags";

export const Route = createFileRoute("/_app/settings/dns/$dnsProviderId/")({
	beforeLoad: () => {
		if (!PHASE_FLAGS.dnsProviders) {
			throw redirect({
				to: "/settings/$section",
				params: { section: "profile" },
			});
		}
	},
	component: Page,
});

function Page() {
	const { dnsProviderId } = Route.useParams();
	return (
		<SettingsView section="dns">
			<ShowDnsZones dnsProviderId={dnsProviderId} />
		</SettingsView>
	);
}
