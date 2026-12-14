import { writeFileSync } from "node:fs";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

// The console is embedded in the gateway binary and served under /ui with a
// strict CSP (script-src 'self'; style-src 'self'): the build must emit only
// external script and style files, never inline code.
// keepPlaceholder restores ui/dist/.gitkeep after emptyOutDir: the Go
// package embeds the directory, which must exist in a fresh checkout.
const keepPlaceholder = (): Plugin => ({
	name: "airlock-keep-placeholder",
	closeBundle() {
		writeFileSync(
			new URL("../internal/ingress/ui/dist/.gitkeep", import.meta.url),
			"",
		);
	},
});

export default defineConfig({
	base: "/ui/",
	plugins: [react(), keepPlaceholder()],
	build: {
		outDir: "../internal/ingress/ui/dist",
		emptyOutDir: true,
		assetsInlineLimit: 0,
		modulePreload: { polyfill: false },
		cssCodeSplit: false,
		sourcemap: false,
		target: "es2023",
	},
	server: {
		// `npm run dev` proxies the API to a local `airlock serve --ui`.
		proxy: Object.fromEntries(
			[
				"/approvals",
				"/grants",
				"/exports",
				"/events",
				"/access",
				"/account",
				"/admin",
				"/registry",
				"/oauth",
				"/ui/auth",
			].map((p) => [p, "http://127.0.0.1:8080"]),
		),
	},
});
