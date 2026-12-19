import { defineWranglerConfig } from "wrangler/experimental-config";

export default defineWranglerConfig({
	define: {
		ENABLE_DEBUG_ROUTES: "false",
	},
	assetsDirectory: "./assets",
});
