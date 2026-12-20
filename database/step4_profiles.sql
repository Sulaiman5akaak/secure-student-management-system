-- ============================================================
-- Step 4: phone number on student records (used by the Profile page)
-- Run in phpMyAdmin (SQL tab) on database: secure_sms. Safe to re-run.
-- ============================================================
USE secure_sms;

ALTER TABLE students
  ADD COLUMN IF NOT EXISTS phone VARCHAR(20) NULL AFTER email;
