<?php
require_once __DIR__ . '/includes/auth.php';
require_login();

$role       = $_SESSION['role'];
$user_id    = (int) $_SESSION['user_id'];
$exam_types = ['quiz', 'midterm', 'final', 'project'];

/** The grade is always computed on the server. The browser never sends a grade. */
function grade_for(float $marks): string
{
    if ($marks >= 80) return 'A';
    if ($marks >= 70) return 'B';
    if ($marks >= 60) return 'C';
    if ($marks >= 50) return 'D';
    return 'F';
}

/** Accepts 0-100 with up to 2 decimals. Returns null when invalid. */
function parse_marks(string $raw): ?float
{
    $raw = trim($raw);
    if (!preg_match('/^\d{1,3}(\.\d{1,2})?$/', $raw)) {
        return null;
    }
    $v = (float) $raw;
    return ($v >= 0 && $v <= 100) ? $v : null;
}

// =====================================================================
// STUDENT: read-only view of their OWN results
// =====================================================================
if ($role === 'student') {
    log_event('view', 'Viewed own exam results');

    $stmt = db()->prepare(
        'SELECT sub.code, sub.name AS subject_name, x.exam_type, x.marks, x.grade
         FROM exam_reports x
         JOIN students st  ON st.id  = x.student_id
         JOIN subjects sub ON sub.id = x.subject_id
         WHERE st.user_id = ?
         ORDER BY sub.code, FIELD(x.exam_type, "quiz", "midterm", "final", "project")'
    );
    $stmt->bind_param('i', $user_id);
    $stmt->execute();
    $results = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);

    $page_title = 'My Results';
    require __DIR__ . '/includes/header.php';
    ?>
    <h2>📝 My Results</h2>
    <table>
        <tr><th>Subject</th><th>Exam</th><th>Marks</th><th>Grade</th></tr>
        <?php if (!$results): ?><tr><td colspan="4" class="muted">No results have been published yet.</td></tr><?php endif; ?>
        <?php foreach ($results as $r): ?>
        <tr>
            <td><?= e($r['code'] . ' - ' . $r['subject_name']) ?></td>
            <td><?= e(ucfirst($r['exam_type'])) ?></td>
            <td><?= e($r['marks']) ?></td>
            <td><span class="status status-grade-<?= e($r['grade'] === 'F' ? 'f' : 'pass') ?>"><?= e($r['grade']) ?></span></td>
        </tr>
        <?php endforeach; ?>
    </table>
    <?php
    require __DIR__ . '/includes/footer.php';
    exit;
}

// =====================================================================
// ADMIN / LECTURER: enter marks. Lecturers only for their own subjects.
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
$exam_type  = (string) ($input['exam_type'] ?? 'quiz');
if (!in_array($exam_type, $exam_types, true)) {
    $exam_type = 'quiz';
}
$error   = '';
$success = isset($_GET['saved']) ? 'Marks saved.' : '';

// Object-level check: a subject that is not yours is an access violation (IDOR).
if ($subject_id !== 0 && !in_array($subject_id, $allowed_ids, true)) {
    log_event('access_denied', "Attempted to open exam results of subject #$subject_id without permission");
    http_response_code(403);
    $page_title = 'Access denied';
    require __DIR__ . '/includes/header.php';
    echo '<div class="alert alert-error">Access denied. This subject is not assigned to you.</div>';
    require __DIR__ . '/includes/footer.php';
    exit;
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

// Existing marks (also used to log what changed)
$existing = [];
if ($subject_id !== 0) {
    $stmt = db()->prepare('SELECT student_id, marks FROM exam_reports WHERE subject_id = ? AND exam_type = ?');
    $stmt->bind_param('is', $subject_id, $exam_type);
    $stmt->execute();
    foreach ($stmt->get_result()->fetch_all(MYSQLI_ASSOC) as $row) {
        $existing[(int) $row['student_id']] = $row['marks'];
    }
}

// ---------------------------------------------------------------------
// Save (all or nothing: one invalid value rejects the whole sheet)
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $subject_id !== 0) {
    require_csrf();
    $posted = $_POST['marks'] ?? [];
    if (!is_array($posted)) {
        $posted = [];
    }

    $clean = [];
    foreach ($posted as $stu_id => $raw) {
        $stu_id = (int) $stu_id;
        if (!in_array($stu_id, $enrolled_ids, true) || !is_string($raw) || trim($raw) === '') {
            continue;   // not enrolled in this subject, or left blank
        }
        $v = parse_marks($raw);
        if ($v === null) {
            $error = 'Marks must be a number between 0 and 100 (up to 2 decimals).';
            break;
        }
        $clean[$stu_id] = $v;
    }

    if ($error === '') {
        try {
            db()->begin_transaction();
            $stmt = db()->prepare(
                'INSERT INTO exam_reports (student_id, subject_id, exam_type, marks, grade, entered_by)
                 VALUES (?, ?, ?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE marks = VALUES(marks), grade = VALUES(grade), entered_by = VALUES(entered_by)'
            );
            $changes = [];
            foreach ($clean as $stu_id => $v) {
                $grade = grade_for($v);
                $stmt->bind_param('iisdsi', $stu_id, $subject_id, $exam_type, $v, $grade, $user_id);
                $stmt->execute();
                $old = $existing[$stu_id] ?? null;
                if ($old === null || (float) $old !== $v) {
                    $changes[] = "student #$stu_id " . ($old === null ? 'new' : "$old") . " -> $v";
                }
            }
            db()->commit();

            // Every grade change is written to the audit log (who, what, old -> new)
            foreach ($changes as $c) {
                log_event('update', "Exam marks ($exam_type, subject #$subject_id): $c");
            }
            redirect('exam_reports.php?subject_id=' . $subject_id . '&exam_type=' . urlencode($exam_type) . '&saved=1');
        } catch (mysqli_sql_exception $ex) {
            db()->rollback();
            error_log('Exam marks save failed: ' . $ex->getMessage());
            $error = 'Could not save marks. Please try again.';
        }
    }
}

if ($subject_id !== 0 && $_SERVER['REQUEST_METHOD'] === 'GET') {
    log_event('view', "Viewed exam sheet: subject #$subject_id ($exam_type)");
}

$page_title = 'Exam Reports';
require __DIR__ . '/includes/header.php';
?>
<h2>📝 Exam Reports</h2>

<?php if ($success): ?><div class="alert alert-success"><?= e($success) ?></div><?php endif; ?>
<?php if ($error): ?><div class="alert alert-error"><?= e($error) ?></div><?php endif; ?>

<?php if (!$my_subjects): ?>
<div class="alert alert-warn">
    <?= $role === 'lecturer' ? 'No subjects are assigned to you yet. Please contact the Admin.' : 'No subjects exist yet. Add one on the Subjects page.' ?>
</div>
<?php else: ?>
<form method="GET" action="exam_reports.php" class="filters">
    <select name="subject_id" required>
        <option value="">Choose subject</option>
        <?php foreach ($my_subjects as $s): ?>
        <option value="<?= e($s['id']) ?>" <?= (int) $s['id'] === $subject_id ? 'selected' : '' ?>>
            <?= e($s['code'] . ' - ' . $s['name']) ?>
        </option>
        <?php endforeach; ?>
    </select>
    <select name="exam_type">
        <?php foreach ($exam_types as $t): ?>
        <option value="<?= e($t) ?>" <?= $t === $exam_type ? 'selected' : '' ?>><?= e(ucfirst($t)) ?></option>
        <?php endforeach; ?>
    </select>
    <button type="submit">Open</button>
</form>

<?php if ($subject_id !== 0): ?>
    <?php if (!$enrolled): ?>
    <div class="alert alert-warn">No students are enrolled in this subject yet.</div>
    <?php else: ?>
    <form method="POST" action="exam_reports.php">
        <?= csrf_field() ?>
        <input type="hidden" name="subject_id" value="<?= e($subject_id) ?>">
        <input type="hidden" name="exam_type" value="<?= e($exam_type) ?>">
        <table>
            <tr><th>Student</th><th>ID</th><th>Marks (0-100)</th><th>Grade</th></tr>
            <?php foreach ($enrolled as $st): ?>
            <?php
                $sid = (int) $st['id'];
                // After a failed save, show what was typed; otherwise show the stored value.
                $shown = ($error !== '' && isset($_POST['marks'][$sid]) && is_string($_POST['marks'][$sid]))
                    ? $_POST['marks'][$sid] : ($existing[$sid] ?? '');
            ?>
            <tr>
                <td><?= e($st['name']) ?></td>
                <td><?= e($st['student_id']) ?></td>
                <td><input type="text" class="marks-input" inputmode="decimal" maxlength="6"
                           name="marks[<?= e($sid) ?>]" value="<?= e($shown) ?>"></td>
                <td><?= isset($existing[$sid]) ? e(grade_for((float) $existing[$sid])) : '-' ?></td>
            </tr>
            <?php endforeach; ?>
        </table>
        <p class="muted">Grades: A 80+, B 70+, C 60+, D 50+, F below 50. Leave a box empty to skip that student.</p>
        <p><button type="submit">Save marks</button></p>
    </form>
    <?php endif; ?>
<?php endif; ?>
<?php endif; ?>

<?php require __DIR__ . '/includes/footer.php'; ?>
