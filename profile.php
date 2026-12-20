<?php
require_once __DIR__ . '/includes/auth.php';
require_role(['admin', 'student']);   // lecturers have no profile editing

$role    = $_SESSION['role'];
$user_id = (int) $_SESSION['user_id'];
$error   = '';
$success = isset($_GET['ok']) ? 'Profile updated.' : '';

// ---------------------------------------------------------------------
// Which record? A student always edits their OWN record, taken from the session.
// The id in the URL is only used by the Admin.
// ---------------------------------------------------------------------
if ($role === 'student') {
    $stmt = db()->prepare('SELECT * FROM students WHERE user_id = ? LIMIT 1');
    $stmt->bind_param('i', $user_id);
} else {
    $rid = (int) ($_GET['id'] ?? $_POST['id'] ?? 0);
    $stmt = db()->prepare('SELECT * FROM students WHERE id = ? LIMIT 1');
    $stmt->bind_param('i', $rid);
}
$stmt->execute();
$rec = $stmt->get_result()->fetch_assoc();

if (!$rec) {
    $page_title = 'Profile';
    require __DIR__ . '/includes/header.php';
    echo '<div class="alert alert-warn">' . ($role === 'student'
        ? 'No student record is linked to your account yet. Please contact the Admin.'
        : 'Student not found. Open a student from the Students page.') . '</div>';
    require __DIR__ . '/includes/footer.php';
    exit;
}
$rec_id = (int) $rec['id'];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_csrf();

    // Field whitelist: a student can change ONLY email and phone, whatever else they send.
    $email = trim((string) ($_POST['email'] ?? ''));
    $phone = trim((string) ($_POST['phone'] ?? ''));

    if (strlen($email) > 100 || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Invalid email format.';
    } elseif ($phone !== '' && !preg_match('/^\+?[0-9 \-]{7,20}$/', $phone)) {
        $error = 'Phone must be 7-20 digits (spaces, dashes and a leading + are allowed).';
    } else {
        $phone_db = $phone === '' ? null : $phone;
        try {
            if ($role === 'admin') {
                $name   = trim((string) ($_POST['name'] ?? ''));
                $sid    = trim((string) ($_POST['student_id'] ?? ''));
                $course = trim((string) ($_POST['course'] ?? ''));

                if (!preg_match("/^[\p{L}\p{M} .'\-]{2,100}$/u", $name)) {
                    $error = 'Invalid name.';
                } elseif (!preg_match('/^[A-Za-z0-9\-]{4,20}$/', $sid)) {
                    $error = 'Student ID must be 4-20 letters, digits or hyphens.';
                } elseif (!preg_match("/^[\p{L}\p{N} &().,\/\-]{2,100}$/u", $course)) {
                    $error = 'Invalid course.';
                } else {
                    $dup = db()->prepare('SELECT 1 FROM students WHERE student_id = ? AND id <> ? LIMIT 1');
                    $dup->bind_param('si', $sid, $rec_id);
                    $dup->execute();
                    if ($dup->get_result()->fetch_row()) {
                        $error = 'Another student already has this Student ID.';
                    } else {
                        $upd = db()->prepare('UPDATE students SET name = ?, student_id = ?, email = ?, phone = ?, course = ? WHERE id = ?');
                        $upd->bind_param('sssssi', $name, $sid, $email, $phone_db, $course, $rec_id);
                        $upd->execute();
                        log_event('update', "Admin updated student record #$rec_id ($sid)");
                        redirect('profile.php?id=' . $rec_id . '&ok=1');
                    }
                }
            } else {
                $upd = db()->prepare('UPDATE students SET email = ?, phone = ? WHERE id = ? AND user_id = ?');
                $upd->bind_param('ssii', $email, $phone_db, $rec_id, $user_id);
                $upd->execute();
                log_event('update', 'Student updated own contact details');
                redirect('profile.php?ok=1');
            }
        } catch (mysqli_sql_exception $ex) {
            error_log('Profile update failed: ' . $ex->getMessage());
            $error = 'Could not save. Please try again.';
        }
    }
    // Keep what the user typed so they can fix it
    $rec['email'] = $email;
    $rec['phone'] = $phone;
    if ($role === 'admin') {
        $rec['name']       = (string) ($_POST['name'] ?? $rec['name']);
        $rec['student_id'] = (string) ($_POST['student_id'] ?? $rec['student_id']);
        $rec['course']     = (string) ($_POST['course'] ?? $rec['course']);
    }
} else {
    log_event('view', $role === 'admin' ? "Viewed profile of student #$rec_id" : 'Viewed own profile');
}

$page_title = 'Profile';
require __DIR__ . '/includes/header.php';
?>
<h2>👤 <?= $role === 'student' ? 'My Profile' : 'Edit Student' ?></h2>

<?php if ($success): ?><div class="alert alert-success"><?= e($success) ?></div><?php endif; ?>
<?php if ($error): ?><div class="alert alert-error"><?= e($error) ?></div><?php endif; ?>

<div class="form-box">
    <form method="POST" action="profile.php">
        <?= csrf_field() ?>
        <input type="hidden" name="id" value="<?= e($rec_id) ?>">

        <label class="muted">Full name</label><br>
        <input type="text" name="name" value="<?= e($rec['name']) ?>" maxlength="100" <?= $role === 'admin' ? 'required' : 'readonly' ?>><br>
        <label class="muted">Student ID</label><br>
        <input type="text" name="student_id" value="<?= e($rec['student_id']) ?>" maxlength="20" <?= $role === 'admin' ? 'required' : 'readonly' ?>><br>
        <label class="muted">Course</label><br>
        <input type="text" name="course" value="<?= e($rec['course']) ?>" maxlength="100" <?= $role === 'admin' ? 'required' : 'readonly' ?>><br>
        <label class="muted">Email</label><br>
        <input type="email" name="email" value="<?= e($rec['email']) ?>" maxlength="100" required><br>
        <label class="muted">Phone</label><br>
        <input type="text" name="phone" value="<?= e($rec['phone'] ?? '') ?>" maxlength="20"><br><br>

        <button type="submit">Save</button>
        <?php if ($role === 'student'): ?>
        <p class="muted">Name, Student ID and course can only be changed by the Admin.</p>
        <?php endif; ?>
    </form>
</div>

<?php require __DIR__ . '/includes/footer.php'; ?>
