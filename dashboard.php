<?php
require_once __DIR__ . '/includes/auth.php';
require_login();

log_event('view', 'Viewed dashboard');

$role = $_SESSION['role'];
$page_title = 'Dashboard';
require __DIR__ . '/includes/header.php';
?>
<h2>Dashboard</h2>

<a href="students.php" class="card">👥<br><?= $role === 'student' ? 'My Record' : 'Students' ?></a>
<a href="attendance.php" class="card">🗓️<br><?= $role === 'student' ? 'My Attendance' : 'Attendance' ?></a>
<a href="exam_reports.php" class="card">📝<br><?= $role === 'student' ? 'My Results' : 'Exam Reports' ?></a>
<a href="assignments.php" class="card">📌<br><?= $role === 'student' ? 'My Assignments' : 'Assignments' ?></a>
<a href="announcements.php" class="card">📢<br>Announcements</a>
<?php if ($role === 'student'): ?>
<a href="profile.php" class="card">👤<br>My Profile</a>
<?php endif; ?>
<?php if ($role === 'admin'): ?>
<a href="subjects.php" class="card">📚<br>Subjects</a>
<a href="users.php" class="card">🔑<br>Users</a>
<a href="activity_log.php" class="card">📋<br>Activity Log</a>
<?php endif; ?>

<?php require __DIR__ . '/includes/footer.php'; ?>
