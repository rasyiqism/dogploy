import { createFileRoute, redirect } from "@tanstack/react-router";
import { ShowDnsRecords } from "~/components/dashboard/settings/dns/show-dns-records";
import { SettingsView } from "~/components/dashboard/settings/settings-view";
import { PHASE_FLAGS } from "~/lib/phase-flags";

export const Route = createFileRoute(
	"/_app/settings/dns/$dnsProviderId/$zoneId",
)({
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
	const { dnsProviderId, zoneId } = Route.useParams();
	return (
		<SettingsView section="dns">
			<ShowDnsRecords dnsProviderId={dnsProviderId} zoneId={zoneId} />
		</SettingsView>
	);
}
