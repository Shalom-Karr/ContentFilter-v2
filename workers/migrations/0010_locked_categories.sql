-- Apply with: npx wrangler d1 migrations apply shalomkarr-filter --remote
-- Apply before deploying the Worker: the list of partners reads this.
-- Categories a super admin lets this partner turn off. All other default categories are locked on their PCs.
ALTER TABLE accounts ADD COLUMN unlocked_categories TEXT NOT NULL DEFAULT '[]';
