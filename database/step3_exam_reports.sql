-- ============================================================
-- Step 3: Exam Reports - one result per student + subject + exam type
-- Run in phpMyAdmin (SQL tab) on database: secure_sms. Safe to re-run.
-- ============================================================
USE secure_sms;

ALTER TABLE exam_reports
  ADD UNIQUE KEY IF NOT EXISTS uq_exam (student_id, subject_id, exam_type);
