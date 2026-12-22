import { definePlugin } from "@mailflare/plugin-sdk";

/** The operator import API: moves a company in from another provider. Off until MAILFLARE_IMPORT_API=1. */
export default definePlugin({
	id: "app-import-api",
	version: "1.0.0",
	mailflare: ">=0.6.0",
	name: "Import API",
	description: "Operator API that brings accounts, mail, calendar, contacts and files from another provider.",
	capabilities: [],
	registers: {},
});
