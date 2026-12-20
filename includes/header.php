<?php
if (!defined('SMS_APP')) {
    http_response_code(403);
    exit;
}
$page_title = $page_title ?? 'Secure SMS';
$show_nav   = $show_nav ?? true;
$body_class = $body_class ?? '';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= e($page_title) ?> - Secure SMS</title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body class="<?= e($body_class) ?>">
<?php if ($show_nav && !empty($_SESSION['user_id'])): ?>
<div class="navbar">
    <span>🔐 Secure SMS</span>
    <span class="nav-right">
        Welcome, <?= e($_SESSION['user']) ?>
        <span class="role-badge"><?= e($_SESSION['role']) ?></span>
        <a href="dashboard.php">Dashboard</a>
        <form method="POST" action="logout.php" class="inline-form">
            <?= csrf_field() ?>
            <button type="submit" class="btn-link">Logout</button>
        </form>
    </span>
</div>
<?php endif; ?>
<div class="content">
