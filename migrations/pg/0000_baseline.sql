CREATE TABLE "import_credentials" (
	"id" text PRIMARY KEY NOT NULL,
	"name" text NOT NULL,
	"prefix" text NOT NULL,
	"key_sha256" text NOT NULL,
	"scopes" text NOT NULL,
	"created_by_user_id" text NOT NULL,
	"created_at" bigint NOT NULL,
	"expires_at" bigint NOT NULL,
	"revoked_at" bigint,
	"last_used_at" bigint,
	"rate_per_minute" bigint DEFAULT 1200 NOT NULL,
	"allowed_ips" text
);
--> statement-breakpoint
CREATE TABLE "import_audit" (
	"id" text PRIMARY KEY NOT NULL,
	"credential_id" text NOT NULL,
	"action" text NOT NULL,
	"target_user_id" text,
	"outcome" text NOT NULL,
	"items" bigint DEFAULT 0 NOT NULL,
	"bytes" bigint DEFAULT 0 NOT NULL,
	"detail" text,
	"ip" text,
	"created_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "import_items" (
	"source_key" text NOT NULL,
	"kind" text NOT NULL,
	"target_id" text NOT NULL,
	"user_id" text NOT NULL,
	"bytes" bigint DEFAULT 0 NOT NULL,
	"credential_id" text NOT NULL,
	"created_at" bigint NOT NULL,
	"updated_at" bigint NOT NULL,
	CONSTRAINT "import_items_user_id_kind_source_key_pk" PRIMARY KEY("user_id","kind","source_key")
);
--> statement-breakpoint
ALTER TABLE "import_credentials" ADD CONSTRAINT "import_credentials_created_by_user_id_users_id_fk" FOREIGN KEY ("created_by_user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
CREATE UNIQUE INDEX "import_credentials_key_sha256_idx" ON "import_credentials" USING btree ("key_sha256");
--> statement-breakpoint
CREATE INDEX "import_audit_credential_idx" ON "import_audit" USING btree ("credential_id","created_at");
--> statement-breakpoint
CREATE INDEX "import_items_user_kind_idx" ON "import_items" USING btree ("user_id","kind");
--> statement-breakpoint
CREATE INDEX "import_items_target_idx" ON "import_items" USING btree ("target_id");
