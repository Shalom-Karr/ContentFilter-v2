-- A login code only works together with the secret its own password check gave out.
ALTER TABLE email_otps ADD COLUMN challenge_hash TEXT;
