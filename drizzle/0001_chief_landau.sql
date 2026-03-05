CREATE TABLE `blocked_ips` (
	`id` int AUTO_INCREMENT NOT NULL,
	`ip_address` varchar(45) NOT NULL,
	`reason` text,
	`blocked_at` timestamp NOT NULL DEFAULT (now()),
	`blocked_by` int,
	`is_permanent` int NOT NULL DEFAULT 1,
	CONSTRAINT `blocked_ips_id` PRIMARY KEY(`id`),
	CONSTRAINT `blocked_ips_ip_address_unique` UNIQUE(`ip_address`)
);
--> statement-breakpoint
CREATE TABLE `bug_submissions` (
	`id` int AUTO_INCREMENT NOT NULL,
	`title` varchar(255) NOT NULL,
	`description` text NOT NULL,
	`severity` enum('low','medium','high','critical') NOT NULL,
	`poc_details` text,
	`affected_url` varchar(500),
	`reporter_email` varchar(320) NOT NULL,
	`status` enum('new','reviewing','fixed','rejected') NOT NULL DEFAULT 'new',
	`assigned_reward` int,
	`attachment_urls` text,
	`created_at` timestamp NOT NULL DEFAULT (now()),
	`updated_at` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `bug_submissions_id` PRIMARY KEY(`id`)
);
