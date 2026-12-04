ALTER TABLE `user` ADD `recovery_opt_in` integer DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE `user` ADD `recovery_opt_in_changed_at` integer;--> statement-breakpoint
ALTER TABLE `user` ADD `news_opt_in` integer DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE `user` ADD `news_opt_in_changed_at` integer;