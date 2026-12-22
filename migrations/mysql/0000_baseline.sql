CREATE TABLE `import_credentials` (
	`id` varchar(191) NOT NULL,
	`name` longtext NOT NULL,
	`prefix` longtext NOT NULL,
	`key_sha256` varchar(191) NOT NULL,
	`scopes` longtext NOT NULL,
	`created_by_user_id` varchar(191) NOT NULL,
	`created_at` bigint NOT NULL,
	`expires_at` bigint NOT NULL,
	`revoked_at` bigint,
	`last_used_at` bigint,
	`rate_per_minute` bigint NOT NULL DEFAULT 1200,
	`allowed_ips` longtext,
	CONSTRAINT `import_credentials_id` PRIMARY KEY(`id`),
	CONSTRAINT `import_credentials_key_sha256_idx` UNIQUE(`key_sha256`)
);
--> statement-breakpoint
CREATE TABLE `import_audit` (
	`id` varchar(191) NOT NULL,
	`credential_id` varchar(191) NOT NULL,
	`action` longtext NOT NULL,
	`target_user_id` longtext,
	`outcome` longtext NOT NULL,
	`items` bigint NOT NULL DEFAULT 0,
	`bytes` bigint NOT NULL DEFAULT 0,
	`detail` longtext,
	`ip` longtext,
	`created_at` bigint NOT NULL,
	CONSTRAINT `import_audit_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `import_items` (
	`source_key` varchar(191) NOT NULL,
	`kind` varchar(191) NOT NULL,
	`target_id` varchar(191) NOT NULL,
	`user_id` varchar(191) NOT NULL,
	`bytes` bigint NOT NULL DEFAULT 0,
	`credential_id` longtext NOT NULL,
	`created_at` bigint NOT NULL,
	`updated_at` bigint NOT NULL,
	CONSTRAINT `import_items_user_id_kind_source_key_pk` PRIMARY KEY(`user_id`,`kind`,`source_key`)
);
--> statement-breakpoint
ALTER TABLE `import_credentials` ADD CONSTRAINT `import_credentials_created_by_user_id_users_id_fk` FOREIGN KEY (`created_by_user_id`) REFERENCES `users`(`id`) ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
CREATE INDEX `import_audit_credential_idx` ON `import_audit` (`credential_id`,`created_at`);
--> statement-breakpoint
CREATE INDEX `import_items_user_kind_idx` ON `import_items` (`user_id`,`kind`);
--> statement-breakpoint
CREATE INDEX `import_items_target_idx` ON `import_items` (`target_id`);
