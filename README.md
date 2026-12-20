# Secure SMS v2 - setup

1. Back up the old folder `C:\xampp\htdocs\secure_sms` (copy it to `secure_sms_old`).
2. In phpMyAdmin, export the `secure_sms` database (backup).
3. Run `database/fyp2_schema.sql` in the SQL tab of `secure_sms`.
4. Copy the contents of this folder into `C:\xampp\htdocs\secure_sms` (replace the 5 old files).
5. Open `http://localhost/secure_sms/login.php` and log in as before.

Test accounts: your existing `admin` user keeps working. To test the Student role, create a user with role `student`
and set `students.user_id` of one student row to that user's id.

## Step 4 files
Run `database/step3_exam_reports.sql` and `database/step4_profiles.sql` (SQL tab), then copy the new PHP files over `secure_sms`.
