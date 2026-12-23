export function Logo() {
	return (
		<div className="logo" aria-hidden="true">
			<svg
				viewBox="0 0 24 24"
				fill="none"
				stroke="currentColor"
				strokeWidth="2"
				strokeLinecap="round"
				strokeLinejoin="round"
				aria-hidden="true"
			>
				<path d="M12 3l7.5 3.6v5.7c0 4.5-3.2 8.2-7.5 9.4-4.3-1.2-7.5-4.9-7.5-9.4V6.6L12 3z" />
				<circle cx="12" cy="11.5" r="2.2" />
				<path d="M12 13.7v2.6" />
			</svg>
		</div>
	);
}

export function Wordmark() {
	return (
		<span className="brand-copy">
			<span className="brand-name">Airlock</span>
		</span>
	);
}
