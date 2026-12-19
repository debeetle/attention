import { bindings, defineConfig, triggers } from "cf/config";

export default defineConfig({
	worker: {
		name: "attention",
		compatibilityDate: "2026-09-28",
		entrypoint: "worker.js",
		workersDev: false,
		placement: {
			mode: "smart",
		},
		cache: {
			enabled: true,
		},
		assets: {
			htmlHandling: "auto-trailing-slash",
			notFoundHandling: "404-page",
		},
		domains: [
			"attention.debeetle.cn.eu.org",
		],
		triggers: [
			triggers.scheduled({
				schedule: "0 * * * *",
			}),
		],
		env: {
			VAPID_PUBLIC_KEY: bindings.text("BJOm2JBG6kQe5CGPhT-SDrv6VpzdtwCANzJKvRZBBawY8eJ0rxeKtftDGNZS6BdCrjDzqZ0PpE-CMkp9SjNnwDs"),
			QWEATHER_LOCATION: bindings.text("101280610"),
			APP_BASE_URL: bindings.text("https://attention.debeetle.cn.eu.org"),
			SUBS: bindings.kv({
				id: "c659f42d555b4a4ca17c7653677e64cc",
			}),
			AI: bindings.ai({}),
			ASSETS: bindings.assets(),
		},
	},
});
