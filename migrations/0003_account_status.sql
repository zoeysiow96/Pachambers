ALTER TABLE users ADD COLUMN account_status TEXT NOT NULL DEFAULT 'active'
 CHECK(account_status IN('active','suspended','deactivated'));

UPDATE users SET account_status='deactivated' WHERE active=0;
