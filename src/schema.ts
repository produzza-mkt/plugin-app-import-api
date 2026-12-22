import { kit } from "@/db/schema/kits";
import { users } from "@/db/schema";

const { table: sqliteTable, text, integer, timestamp, index, uniqueIndex } = kit;

export const importCredentials = sqliteTable("import_credentials", {
	id: text("id").primaryKey(),
	name: text("name").notNull(),
	prefix: text("prefix").notNull(),
	keySha256: text("key_sha256").notNull(),
	/** JSON array of import scopes (src/lib/import-api/scopes.ts). */
	scopes: text("scopes").notNull(),
	createdByUserId: text("created_by_user_id").notNull().references(() => users.id, { onDelete: "cascade" }),
	createdAt: timestamp("created_at").notNull().$defaultFn(() => new Date()),
	expiresAt: timestamp("expires_at").notNull(),
	revokedAt: timestamp("revoked_at"),
	lastUsedAt: timestamp("last_used_at"),
	ratePerMinute: integer("rate_per_minute").notNull().default(1200),
	/** JSON array of client IP addresses allowed to use it (rc2, migration 9009); null means any. */
	allowedIps: text("allowed_ips"),
}, (t) => [uniqueIndex("import_credentials_key_sha256_idx").on(t.keySha256)]);

/** Fork: one row per import API call (a batch counts once), refused calls included. Survives the credential. */
export const importAudit = sqliteTable("import_audit", {
	id: text("id").primaryKey(),
	credentialId: text("credential_id").notNull(),
	action: text("action").notNull(),
	targetUserId: text("target_user_id"),
	outcome: text("outcome").notNull(),
	items: integer("items").notNull().default(0),
	bytes: integer("bytes").notNull().default(0),
	detail: text("detail"),
	ip: text("ip"),
	createdAt: timestamp("created_at").notNull().$defaultFn(() => new Date()),
}, (t) => [index("import_audit_credential_idx").on(t.credentialId, t.createdAt)]);

/**
 * Fork: what the import API created, keyed by owner, kind and the caller's source id, so a retried or repeated call
 * never duplicates, and a source id never reaches another owner's item or another kind (rc2, migration 9009).
 * `user_id` is the account the item belongs to ('' for rows recorded without one before 9009).
 */
export const importItems = sqliteTable("import_items", {
	sourceKey: text("source_key").notNull(),
	kind: text("kind").notNull(),
	targetId: text("target_id").notNull(),
	userId: text("user_id").notNull(),
	bytes: integer("bytes").notNull().default(0),
	credentialId: text("credential_id").notNull(),
	createdAt: timestamp("created_at").notNull().$defaultFn(() => new Date()),
	updatedAt: timestamp("updated_at").notNull().$defaultFn(() => new Date()),
}, (t) => [
	// The table's primary key (see the baseline); the schema kit has no composite key, and queries only need the columns.
	uniqueIndex("import_items_pk").on(t.userId, t.kind, t.sourceKey),
	index("import_items_user_kind_idx").on(t.userId, t.kind),
	index("import_items_target_idx").on(t.targetId),
]);
