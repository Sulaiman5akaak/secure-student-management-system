<?php
require_once __DIR__ . '/includes/auth.php';
require_login();

$role    = $_SESSION['role'];
$user_id = (int) $_SESSION['user_id'];
$error   = '';
$success = isset($_GET['added']) ? 'Student added successfully.' : '';

// ---------------------------------------------------------------------
// Add student (admin only)
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_role(['admin']);   // anyone else is denied and the attempt is logged
    require_csrf();

    $name       = trim((string) ($_POST['name'] ?? ''));
    $student_id = trim((string) ($_POST['student_id'] ?? ''));
    $email      = trim((string) ($_POST['email'] ?? ''));
    $course     = trim((string) ($_POST['course'] ?? ''));

    // Validate on input. Escape on output (e()). Both are needed.
    if ($name === '' || $student_id === '' || $email === '' || $course === '') {
        $error = 'All fields are required.';
    } elseif (!preg_match("/^[\p{L}\p{M} .'\-]{2,100}$/u", $name)) {
        $error = 'Name may contain letters, spaces, dots, apostrophes and hyphens only (2-100 characters).';
    } elseif (!preg_match('/^[A-Za-z0-9\-]{4,20}$/', $student_id)) {
        $error = 'Student ID must be 4-20 letters, digits or hyphens.';
    } elseif (strlen($email) > 100 || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Invalid email format.';
    } elseif (!preg_match("/^[\p{L}\p{N} &().,\/\-]{2,100}$/u", $course)) {
        $error = 'Course contains invalid characters (2-100 characters allowed).';
    } else {
        try {
            $chk = db()->prepare('SELECT 1 FROM students WHERE student_id = ? LIMIT 1');
            $chk->bind_param('s', $student_id);
            $chk->execute();
            if ($chk->get_result()->fetch_row()) {
                $error = 'A student with this Student ID already exists.';
            } else {
                $ins = db()->prepare('INSERT INTO students (name, student_id, email, course) VALUES (?, ?, ?, ?)');
                $ins->bind_param('ssss', $name, $student_id, $email, $course);
                $ins->execute();
                log_event('create', 'Added new student: ' . $name . ' (' . $student_id . ')');
                redirect('students.php?added=1');   // Post/Redirect/Get: refresh does not resubmit
            }
        } catch (mysqli_sql_exception $ex) {
            error_log('Add student failed: ' . $ex->getMessage());
            $error = 'Could not save the record. Please try again.';
        }
    }
}

// ---------------------------------------------------------------------
// Read, by role (least privilege):
//   student  -> only their own record
//   lecturer -> only students enrolled in subjects assigned to them
//   admin    -> everyone
// ---------------------------------------------------------------------
log_event('view', 'Viewed students page');

$cols = 'st.id, st.name, st.student_id, st.email, st.phone, st.course, st.created_at';
if ($role === 'student') {
    $stmt = db()->prepare("SELECT $cols FROM students st WHERE st.user_id = ? ORDER BY st.id");
    $stmt->bind_param('i', $user_id);
    $stmt->execute();
    $rows = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
} elseif ($role === 'lecturer') {
    $stmt = db()->prepare(
        "SELECT DISTINCT $cols
         FROM students st
         JOIN enrollments e ON e.student_id = st.id
         JOIN subjects sub  ON sub.id = e.subject_id
         WHERE sub.lecturer_id = ?
         ORDER BY st.name"
    );
    $stmt->bind_param('i', $user_id);
    $stmt->execute();
    $rows = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
} else {
    $rows = db()->query("SELECT $cols FROM students st ORDER BY st.created_at DESC")->fetch_all(MYSQLI_ASSOC);
}

$page_title = $role === 'student' ? 'My Record' : 'Students';
require __DIR__ . '/includes/header.php';
?>
<h2><?= $role === 'student' ? 'My Record' : 'Student Records' ?></h2>

<?php if ($success): ?><div class="alert alert-success"><?= e($success) ?></div><?php endif; ?>
<?php if ($error): ?><div class="alert alert-error"><?= e($error) ?></div><?php endif; ?>

<?php if ($role === 'admin'): ?>
<div class="form-box">
    <h3>Add New Student</h3>
    <form method="POST" action="students.php">
        <?= csrf_field() ?>
        <input type="text" name="name" placeholder="Full Name" maxlength="100" required><br>
        <input type="text" name="student_id" placeholder="Student ID" maxlength="20" required><br>
        <input type="email" name="email" placeholder="Email" maxlength="100" required><br>
        <input type="text" name="course" placeholder="Course" maxlength="100" required><br><br>
        <button type="submit">Add Student</button>
    </form>
</div>
<?php elseif ($role === 'lecturer'): ?>
<div class="alert alert-warn">View-only. You see the students enrolled in your subjects.</div>
<?php else: ?>
<p><a class="btn" href="profile.php">Edit my contact details</a></p>
<?php endif; ?>

<h3><?= $role === 'student' ? 'Your details' : 'Students' ?></h3>
<table>
    <tr>
        <th>#</th><th>Name</th><th>Student ID</th><th>Email</th><th>Phone</th><th>Course</th><th>Date Added</th>
        <?php if ($role === 'admin'): ?><th></th><?php endif; ?>
    </tr>
    <?php if (!$rows): ?>
    <tr><td colspan="8" class="muted">
        <?= $role === 'student' ? 'No student record is linked to your account yet. Please contact the Admin.' : 'No students found.' ?>
    </td></tr>
    <?php endif; ?>
    <?php foreach ($rows as $row): ?>
    <tr>
        <td><?= e($row['id']) ?></td>
        <td><?= e($row['name']) ?></td>
        <td><?= e($row['student_id']) ?></td>
        <td><?= e($row['email']) ?></td>
        <td><?= e($row['phone'] ?? '-') ?></td>
        <td><?= e($row['course']) ?></td>
        <td><?= e($row['created_at']) ?></td>
        <?php if ($role === 'admin'): ?>
        <td><a href="profile.php?id=<?= e($row['id']) ?>">Edit</a></td>
        <?php endif; ?>
    </tr>
    <?php endforeach; ?>
</table>

<?php require __DIR__ . '/includes/footer.php'; ?>
