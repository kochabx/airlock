export { OTPInput, useShake } from "@/shared/ui/OTPInput.tsx";
export { Choices, type Option, Select } from "@/shared/ui/Select.tsx";
export { Tooltip } from "@/shared/ui/Tooltip.tsx";

export function Icon({ d, className }: { d: string; className?: string }) {
	return (
		<svg viewBox="0 0 24 24" aria-hidden="true" className={className}>
			<path d={d} />
		</svg>
	);
}

export const icons = {
	check: "m5 12 5 5 9-10",
	close: "M6 6l12 12M18 6 6 18",
	chevronDown: "m6 9 6 6 6-6",
	chevronRight: "m9 6 6 6-6 6",
	refresh: "M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7",
	search: "m21 21-4.3-4.3M11 18a7 7 0 1 1 0-14 7 7 0 0 1 0 14Z",
	ok: "M9 12l2 2 4-4m6 2a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z",
	alert: "M12 7v6M12 17h0",
	bolt: "M13 2 4 14h7l-1 8 9-12h-7l1-8Z",
	download: "M12 3v12m0 0-4-4m4 4 4-4M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2",
	importExport: "M7 16V4m0 0L3 8m4-4 4 4m6 0v12m0 0 4-4m-4 4-4-4",
	eye: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z",
	eyeOff:
		"M3 3l18 18M10.6 10.6a2 2 0 0 0 2.8 2.8M9.9 5.1A10.7 10.7 0 0 1 12 5c6 0 9.5 7 9.5 7a16.4 16.4 0 0 1-3.2 4.3M6.6 6.6A16.7 16.7 0 0 0 2.5 12s3.5 7 9.5 7a9.9 9.9 0 0 0 4.4-1",
	menu: "M4 7h16M4 12h16M4 17h16",
	moon: "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z",
	activity: "M3 12h4l3-8 4 16 3-8h4",
};
