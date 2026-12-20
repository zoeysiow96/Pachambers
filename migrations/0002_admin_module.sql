ALTER TABLE users ADD COLUMN login_id TEXT;
ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN password_expires_at INTEGER;
ALTER TABLE users ADD COLUMN contact_email TEXT;
ALTER TABLE users ADD COLUMN phone TEXT;
ALTER TABLE users ADD COLUMN correspondence_address TEXT;
ALTER TABLE users ADD COLUMN client_type TEXT;
ALTER TABLE users ADD COLUMN registration_no TEXT;
ALTER TABLE users ADD COLUMN contact_person TEXT;

UPDATE users
SET login_id = 'user_' || substr(replace(id, '-', ''), 1, 12)
WHERE login_id IS NULL;

CREATE UNIQUE INDEX users_login_id ON users(login_id);

ALTER TABLE cases ADD COLUMN court_case_no TEXT;
ALTER TABLE cases ADD COLUMN plaintiff TEXT;
ALTER TABLE cases ADD COLUMN defendant TEXT;
ALTER TABLE cases ADD COLUMN opposing_solicitors TEXT;
ALTER TABLE cases ADD COLUMN next_hearing TEXT;
ALTER TABLE cases ADD COLUMN internal_remarks TEXT;

CREATE TABLE case_clients(
 case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
 client_id TEXT NOT NULL REFERENCES users(id),
 assigned_at INTEGER NOT NULL,
 PRIMARY KEY(case_id,client_id)
);

INSERT INTO case_clients(case_id,client_id,assigned_at)
SELECT id,client_id,created_at FROM cases;

CREATE INDEX case_clients_client ON case_clients(client_id,case_id);
