<?php
require_once __DIR__ . '/includes/auth.php';

// Logout only works as a POST with a valid CSRF token, so another site cannot log the user out.
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    redirect(empty($_SESSION['user_id']) ? 'login.php' : 'dashboard.php');
}
if (!csrf_verify()) {
    log_event('access_denied', 'CSRF token validation failed on logout.php');
    http_response_code(403);
    exit('Invalid or expired request.');
}

if (!empty($_SESSION['user_id'])) {
    log_event('logout', 'User logged out');
}
destroy_session();
redirect('login.php?loggedout=1');
