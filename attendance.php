<?php
require_once __DIR__ . '/includes/auth.php';
require_login();

$role     = $_SESSION['role'];
$user_id  = (int) $_SESSION['user_id'];
$statuses = ['present', 'absent', 'late', 'excused'];

/**
 * Returns the date string if it is a real Y-m-d date, otherwise null.
 * Only digits and dashes can pass, so it is safe in a redirect header.
 * @psalm-taint-escape header
 */
function valid_date(string $d): ?string
{
    $dt = DateTime::createFromFormat('Y-m-d', $d);
    $err = DateTime::getLastErrors();
    if (!$dt || ($err && ($err['warning_count'] > 0 || $err['error_count'] > 0)) || $dt->format('Y-m-d') !== $d) {
        return null;
    }
    return $d;
}

// =====================================================================
// STUDENT: read-only view of their OWN attendance
// =====================================================================
if ($role === 'student') {
    log_event('view', 'Viewed own attendance');

    $stmt = db()->prepare(
        'SELECT sub.code, sub.name AS subject_name, a.attendance_date, a.status
         FROM attendance a
         JOIN students st  ON st.id  = a.student_id
         JOIN subjects sub ON sub.id = a.subject_id
         WHERE st.user_id = ?
         ORDER BY a.attendance_date DESC, sub.code'
    );
    $stmt->bind_param('i', $user_id);
    $stmt->execute();
    $records = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);

    $summary = [];
    foreach ($records as $r) {
        $k = $r['code'];
        $summary[$k] ??= ['name' => $r['subject_name'], 'total' => 0, 'attended' => 0];
        $summary[$k]['total']++;
        if ($r['status'] === 'present' || $r['status'] === 'late') {
            $summary[$k]['attended']++;
        }
    }

    $page_title = 'My Attendance';
    require __DIR__ . '/includes/header.php';
    ?>
    <h2>🗓️ My Attendance</h2>

    <?php if ($summary): ?>
    <table>
        <tr><th>Subject</th><th>Classes recorded</th><th>Attended</th><th>Rate</th></tr>
        <?php foreach ($summary as $code => $s): ?>
        <tr>
            <td><?= e($code . ' - ' . $s['name']) ?></td>
            <td><?= e($s['total']) ?></td>
            <td><?= e($s['attended']) ?></td>
            <td><?= e(round($s['attended'] * 100 / $s['total'])) ?>%</td>
        </tr>
        <?php endforeach; ?>
    </table>
    <p class="muted">Attended = present + late.</p>
    <?php endif; ?>

    <h3>History</h3>
    <table>
        <tr><th>Date</th><th>Subject</th><th>Status</th></tr>
        <?php if (!$records): ?><tr><td colspan="3" class="muted">No attendance recorded yet.</td></tr><?php endif; ?>
        <?php foreach ($records as $r): ?>
        <tr>
            <td><?= e($r['attendance_date']) ?></td>
            <td><?= e($r['code']) ?></td>
            <td><span class="status status-<?= e($r['status']) ?>"><?= e($r['status']) ?></span></td>
        </tr>
        <?php endforeach; ?>
    </table>
    <?php
    require __DIR__ . '/includes/footer.php';
    exit;
}

// =====================================================================
// ADMIN / LECTURER: mark attendance
// Lecturers can only use subjects assigned to them.
// =====================================================================
if ($role === 'lecturer') {
    $stmt = db()->prepare('SELECT id, code, name FROM subjects WHERE lecturer_id = ? ORDER BY code');
    $stmt->bind_param('i', $user_id);
    $stmt->execute();
    $my_subjects = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
} else {
    $my_subjects = db()->query('SELECT id, code, name FROM subjects ORDER BY code')->fetch_all(MYSQLI_ASSOC);
}
$allowed_ids = array_map('intval', array_column($my_subjects, 'id'));

$input      = $_SERVER['REQUEST_METHOD'] === 'POST' ? $_POST : $_GET;
$subject_id = (int) ($input['subject_id'] ?? 0);
$date_raw   = (string) ($input['date'] ?? date('Y-m-d'));
$error      = '';
$success    = isset($_GET['saved']) ? 'Attendance saved.' : '';

// Object-level check: asking for a subject that is not yours is an access violation (IDOR).
if ($subject_id !== 0 && !in_array($subject_id, $allowed_ids, true)) {
    log_event('access_denied', "Attempted to open attendance of subject #$subject_id without permission");
    http_response_code(403);
    $page_title = 'Access denied';
    require __DIR__ . '/includes/header.php';
    echo '<div class="alert alert-error">Access denied. This subject is not assigned to you.</div>';
    require __DIR__ . '/includes/footer.php';
    exit;
}

$date = valid_date($date_raw);
if ($date === null) {
    $error = 'Invalid date.';
    $date  = date('Y-m-d');
} elseif ($date > date('Y-m-d')) {
    $error = 'You cannot record attendance for a future date.';
    $date  = date('Y-m-d');
}

$enrolled = [];
if ($subject_id !== 0) {
    $stmt = db()->prepare(
        'SELECT st.id, st.name, st.student_id
         FROM enrollments e JOIN students st ON st.id = e.student_id
         WHERE e.subject_id = ? ORDER BY st.name'
    );
    $stmt->bind_param('i', $subject_id);
    $stmt->execute();
    $enrolled = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
}
$enrolled_ids = array_map('intval', array_column($enrolled, 'id'));

// ---------------------------------------------------------------------
// Save
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $subject_id !== 0 && $error === '') {
    require_csrf();
    $posted = $_POST['status'] ?? [];
    if (!is_array($posted)) {
        $posted = [];
    }

    try {
        db()->begin_transaction();
        $stmt = db()->prepare(
            'INSERT INTO attendance (student_id, subject_id, attendance_date, status, marked_by)
             VALUES (?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE status = VALUES(status), marked_by = VALUES(marked_by)'
        );
        $count = 0;
        foreach ($posted as $stu_id => $status) {
            $stu_id = (int) $stu_id;
            // Only students enrolled in THIS subject, and only known status values
            if (!in_array($stu_id, $enrolled_ids, true) || !in_array($status, $statuses, true)) {
                continue;
            }
            $stmt->bind_param('iissi', $stu_id, $subject_id, $date, $status, $user_id);
            $stmt->execute();
            $count++;
        }
        db()->commit();
        log_event('update', "Saved attendance: subject #$subject_id, $date ($count students)");
        redirect('attendance.php?subject_id=' . $subject_id . '&date=' . urlencode($date) . '&saved=1');
    } catch (mysqli_sql_exception $ex) {
        db()->rollback();
        error_log('Attendance save failed: ' . $ex->getMessage());
        $error = 'Could not save attendance. Please try again.';
    }
}

// Existing marks for the selected subject and date
$existing = [];
if ($subject_id !== 0) {
    $stmt = db()->prepare('SELECT student_id, status FROM attendance WHERE subject_id = ? AND attendance_date = ?');
    $stmt->bind_param('is', $subject_id, $date);
    $stmt->execute();
    foreach ($stmt->get_result()->fetch_all(MYSQLI_ASSOC) as $row) {
        $existing[(int) $row['student_id']] = $row['status'];
    }
    log_event('view', "Viewed attendance sheet: subject #$subject_id, $date");
}

$page_title = 'Attendance';
require __DIR__ . '/includes/header.php';
?>
<h2>🗓️ Attendance</h2>

<?php if ($success): ?><div class="alert alert-success"><?= e($success) ?></div><?php endif; ?>
<?php if ($error): ?><div class="alert alert-error"><?= e($error) ?></div><?php endif; ?>

<?php if (!$my_subjects): ?>
<div class="alert alert-warn">
    <?= $role === 'lecturer' ? 'No subjects are assigned to you yet. Please contact the Admin.' : 'No subjects exist yet. Add one on the Subjects page.' ?>
</div>
<?php else: ?>
<form method="GET" action="attendance.php" class="filters">
    <select name="subject_id" required>
        <option value="">Choose subject</option>
        <?php foreach ($my_subjects as $s): ?>
        <option value="<?= e($s['id']) ?>" <?= (int) $s['id'] === $subject_id ? 'selected' : '' ?>>
            <?= e($s['code'] . ' - ' . $s['name']) ?>
        </option>
        <?php endforeach; ?>
    </select>
    <input type="date" name="date" value="<?= e($date) ?>" max="<?= e(date('Y-m-d')) ?>" required>
    <button type="submit">Open</button>
</form>

<?php if ($subject_id !== 0): ?>
    <?php if (!$enrolled): ?>
    <div class="alert alert-warn">No students are enrolled in this subject yet.</div>
    <?php else: ?>
    <form method="POST" action="attendance.php">
        <?= csrf_field() ?>
        <input type="hidden" name="subject_id" value="<?= e($subject_id) ?>">
        <input type="hidden" name="date" value="<?= e($date) ?>">
        <table>
            <tr><th>Student</th><th>ID</th><?php foreach ($statuses as $s): ?><th><?= e(ucfirst($s)) ?></th><?php endforeach; ?></tr>
            <?php foreach ($enrolled as $st): ?>
            <?php $current = $existing[(int) $st['id']] ?? 'present'; ?>
            <tr>
                <td><?= e($st['name']) ?></td>
                <td><?= e($st['student_id']) ?></td>
                <?php foreach ($statuses as $s): ?>
                <td><input type="radio" name="status[<?= e($st['id']) ?>]" value="<?= e($s) ?>" <?= $current === $s ? 'checked' : '' ?>></td>
                <?php endforeach; ?>
            </tr>
            <?php endforeach; ?>
        </table>
        <p><button type="submit">Save attendance</button></p>
    </form>
    <?php endif; ?>
<?php endif; ?>
<?php endif; ?>

<?php require __DIR__ . '/includes/footer.php'; ?>
