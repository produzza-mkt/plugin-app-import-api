CREATE TABLE `import_credentials` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`prefix` text NOT NULL,
	`key_sha256` text NOT NULL,
	`scopes` text NOT NULL,
	`created_by_user_id` text NOT NULL,
	`created_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	`revoked_at` integer,
	`last_used_at` integer,
	`rate_per_minute` integer DEFAULT 1200 NOT NULL,
	`allowed_ips` text,
	FOREIGN KEY (`created_by_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `import_credentials_key_sha256_idx` ON `import_credentials` (`key_sha256`);
--> statement-breakpoint
CREATE TABLE `import_audit` (
	`id` text PRIMARY KEY NOT NULL,
	`credential_id` text NOT NULL,
	`action` text NOT NULL,
	`target_user_id` text,
	`outcome` text NOT NULL,
	`items` integer DEFAULT 0 NOT NULL,
	`bytes` integer DEFAULT 0 NOT NULL,
	`detail` text,
	`ip` text,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `import_audit_credential_idx` ON `import_audit` (`credential_id`,`created_at`);
--> statement-breakpoint
CREATE TABLE `import_items` (
	`source_key` text NOT NULL,
	`kind` text NOT NULL,
	`target_id` text NOT NULL,
	`user_id` text NOT NULL,
	`bytes` integer DEFAULT 0 NOT NULL,
	`credential_id` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	PRIMARY KEY(`user_id`, `kind`, `source_key`)
);
--> statement-breakpoint
CREATE INDEX `import_items_user_kind_idx` ON `import_items` (`user_id`,`kind`);
--> statement-breakpoint
CREATE INDEX `import_items_target_idx` ON `import_items` (`target_id`);
