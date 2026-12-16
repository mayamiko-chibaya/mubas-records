<?php

declare(strict_types=1);

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_set_cookie_params([
        'httponly' => true,
        'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
        'samesite' => 'Lax',
    ]);
    session_start();
}

function requireUserLogin(): void
{
    if (empty($_SESSION['user_id']) || empty($_SESSION['user_role'])) {
        $requested = basename((string) ($_SERVER['PHP_SELF'] ?? 'login.php'));
        header('Location: login.php?next=' . rawurlencode($requested));
        exit;
    }
}

function requireStaffLogin(): void
{
    requireUserLogin();
    if ($_SESSION['user_role'] !== 'staff') {
        header('Location: student_portal.php');
        exit;
    }
}

function requireStaffOrAdminLogin(): void
{
    if (($_SESSION['user_role'] ?? '') === 'admin' && !empty($_SESSION['admin_id'])) {
        return;
    }

    requireStaffLogin();
}

function requireAdminLogin(): void
{
    if (($_SESSION['user_role'] ?? '') !== 'admin' || empty($_SESSION['admin_id'])) {
        header('Location: login.php?role=admin&next=admin_portal.php');
        exit;
    }
}

function requireCsrfToken(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }

    return $_SESSION['csrf_token'];
}
