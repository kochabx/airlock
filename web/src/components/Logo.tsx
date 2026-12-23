export function Logo() {
	return (
		<div className="logo" aria-hidden="true">
			<svg viewBox="0 0 32 32" fill="none" aria-hidden="true">
				<path
					className="logo-door-left"
					d="M6 7h7v5h-2v8h2v5H6V7Z"
					fill="currentColor"
				/>
				<path
					className="logo-door-right"
					d="M26 7h-7v5h2v8h-2v5h7V7Z"
					fill="currentColor"
				/>
				<line
					className="logo-seal"
					x1="16"
					y1="6"
					x2="16"
					y2="26"
					stroke="#10b981"
					strokeWidth="2"
					strokeLinecap="round"
				/>
				<circle className="logo-core" cx="16" cy="16" r="2.2" fill="#10b981" />
			</svg>
		</div>
	);
}

export function Wordmark() {
	return (
		<span className="brand-copy">
			<span className="brand-name">Airlock</span>
			<span className="brand-sub">kochabx/airlock</span>
		</span>
	);
}
