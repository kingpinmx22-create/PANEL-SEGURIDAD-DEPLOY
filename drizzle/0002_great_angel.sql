CREATE TABLE `exposed_files` (
	`id` int AUTO_INCREMENT NOT NULL,
	`domain` varchar(255) NOT NULL,
	`filename` varchar(255) NOT NULL,
	`url` varchar(500) NOT NULL,
	`file_type` enum('backup','compressed','database','source-code','other') NOT NULL,
	`compression_type` varchar(50),
	`file_size` int,
	`status_code` int NOT NULL,
	`is_publicly_accessible` int NOT NULL DEFAULT 0,
	`risk_level` enum('CRITICAL','HIGH','MEDIUM','LOW') NOT NULL,
	`impact` text,
	`remediation` text,
	`discovery_method` varchar(100),
	`created_at` timestamp NOT NULL DEFAULT (now()),
	`updated_at` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `exposed_files_id` PRIMARY KEY(`id`)
);
