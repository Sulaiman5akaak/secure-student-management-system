-- ============================================================
-- Secure SMS - FYP2 schema extension (corrected version)
-- Run in phpMyAdmin (SQL tab) on database: secure_sms
-- Target: XAMPP (MariaDB). Take an export/backup first.
-- Existing tables kept: users, students, activity_logs
-- Note: the students table uses the column "name" (not full_name).
-- ============================================================

USE secure_sms;

-- ------------------------------------------------------------
-- 1) Extend existing tables
--    ADD COLUMN IF NOT EXISTS is safe to run twice.
-- ------------------------------------------------------------

-- Link a student record to a login account, so a Student can only
-- ever see THEIR OWN record (prevents broken access control / IDOR).
ALTER TABLE students
  ADD COLUMN IF NOT EXISTS user_id INT NULL UNIQUE AFTER id;

-- Brute-force protection (lockout after repeated failed logins)
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS failed_attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS locked_until DATETIME NULL,
  ADD COLUMN IF NOT EXISTS created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP;

-- Better audit trail: user id + an event category for filtering
ALTER TABLE activity_logs
  ADD COLUMN IF NOT EXISTS user_id INT NULL AFTER id,
  ADD COLUMN IF NOT EXISTS event_type
    ENUM('login_success','login_failed','access_denied','create','update','delete','view','logout')
    NOT NULL DEFAULT 'view' AFTER action;

-- Label the log rows that already exist from the FYP1 prototype
UPDATE activity_logs SET event_type = 'login_success' WHERE action = 'User logged in';
UPDATE activity_logs SET event_type = 'login_failed'  WHERE action = 'Failed login attempt';
UPDATE activity_logs SET event_type = 'logout'        WHERE action = 'User logged out';
UPDATE activity_logs SET event_type = 'create'        WHERE action LIKE 'Added new student:%';

-- ------------------------------------------------------------
-- 1b) Foreign key students.user_id -> users.id
--     Run this ONCE. If it says the constraint already exists (or the
--     column types do not match), skip it: the app works without it.
-- ------------------------------------------------------------
ALTER TABLE students
  ADD CONSTRAINT fk_students_user
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;

-- ------------------------------------------------------------
-- 2) New FYP2 tables (CREATE TABLE IF NOT EXISTS is safe to re-run)
-- ------------------------------------------------------------

CREATE TABLE IF NOT EXISTS subjects (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  code        VARCHAR(20)  NOT NULL UNIQUE,
  name        VARCHAR(150) NOT NULL,
  lecturer_id INT NULL,
  created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_subjects_lecturer FOREIGN KEY (lecturer_id)
    REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Which students take which subject (lecturers only see their own subjects' students)
CREATE TABLE IF NOT EXISTS enrollments (
  student_id INT NOT NULL,
  subject_id INT NOT NULL,
  PRIMARY KEY (student_id, subject_id),
  CONSTRAINT fk_enr_student FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
  CONSTRAINT fk_enr_subject FOREIGN KEY (subject_id) REFERENCES subjects(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS attendance (
  id              INT AUTO_INCREMENT PRIMARY KEY,
  student_id      INT NOT NULL,
  subject_id      INT NOT NULL,
  attendance_date DATE NOT NULL,
  status          ENUM('present','absent','late','excused') NOT NULL,
  marked_by       INT NULL,
  created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_att (student_id, subject_id, attendance_date),
  CONSTRAINT fk_att_student FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
  CONSTRAINT fk_att_subject FOREIGN KEY (subject_id) REFERENCES subjects(id) ON DELETE CASCADE,
  CONSTRAINT fk_att_marker  FOREIGN KEY (marked_by)  REFERENCES users(id)    ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS assignments (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  subject_id  INT NOT NULL,
  title       VARCHAR(200) NOT NULL,
  description TEXT NULL,
  due_date    DATETIME NULL,
  created_by  INT NULL,
  created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_asg_subject FOREIGN KEY (subject_id) REFERENCES subjects(id) ON DELETE CASCADE,
  CONSTRAINT fk_asg_creator FOREIGN KEY (created_by) REFERENCES users(id)    ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS exam_reports (
  id         INT AUTO_INCREMENT PRIMARY KEY,
  student_id INT NOT NULL,
  subject_id INT NOT NULL,
  exam_type  ENUM('quiz','midterm','final','project') NOT NULL,
  marks      DECIMAL(5,2) NOT NULL,
  grade      VARCHAR(3) NULL,
  entered_by INT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_exam_student FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
  CONSTRAINT fk_exam_subject FOREIGN KEY (subject_id) REFERENCES subjects(id) ON DELETE CASCADE,
  CONSTRAINT fk_exam_entry   FOREIGN KEY (entered_by) REFERENCES users(id)    ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS announcements (
  id         INT AUTO_INCREMENT PRIMARY KEY,
  title      VARCHAR(200) NOT NULL,
  body       TEXT NOT NULL,
  audience   ENUM('all','lecturer','student') NOT NULL DEFAULT 'all',
  created_by INT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_ann_creator FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ------------------------------------------------------------
-- 3) Optional clean-up: duplicate student IDs
--    The prototype data has the same student_id twice (Ahmed Ali, 52215001).
--    Delete the duplicate row in phpMyAdmin, then run this to enforce it in the DB too:
-- ------------------------------------------------------------
-- ALTER TABLE students ADD UNIQUE KEY uq_student_id (student_id);

-- ------------------------------------------------------------
-- 4) Least-privilege DB account (use this instead of root)
--    1. Change the password below.  2. Run these lines.
--    3. Put 'sms_app' and the password in config/config.php.
--    The audit table is INSERT + SELECT only, so even a hacked app
--    account cannot edit or delete log entries.
-- ------------------------------------------------------------
-- CREATE USER IF NOT EXISTS 'sms_app'@'localhost' IDENTIFIED BY 'CHANGE_ME_STRONG_PASSWORD';
-- GRANT SELECT, INSERT, UPDATE ON secure_sms.users TO 'sms_app'@'localhost';
-- GRANT SELECT, INSERT, UPDATE, DELETE ON secure_sms.students TO 'sms_app'@'localhost';
-- GRANT SELECT, INSERT, UPDATE, DELETE ON secure_sms.subjects TO 'sms_app'@'localhost';
-- GRANT SELECT, INSERT, UPDATE, DELETE ON secure_sms.enrollments TO 'sms_app'@'localhost';
-- GRANT SELECT, INSERT, UPDATE, DELETE ON secure_sms.attendance TO 'sms_app'@'localhost';
-- GRANT SELECT, INSERT, UPDATE, DELETE ON secure_sms.assignments TO 'sms_app'@'localhost';
-- GRANT SELECT, INSERT, UPDATE, DELETE ON secure_sms.exam_reports TO 'sms_app'@'localhost';
-- GRANT SELECT, INSERT, UPDATE, DELETE ON secure_sms.announcements TO 'sms_app'@'localhost';
-- GRANT SELECT, INSERT ON secure_sms.activity_logs TO 'sms_app'@'localhost';
-- FLUSH PRIVILEGES;
