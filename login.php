<?php

declare(strict_types=1);

require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/db.php';

if (($_SESSION['user_role'] ?? '') === 'admin' && !empty($_SESSION['admin_id'])) {
    header('Location: admin_portal.php');
    exit;
}

if (!empty($_SESSION['user_id'])) {
    $destination = ($_SESSION['user_role'] ?? '') === 'staff' ? 'students.php' : 'student_portal.php';
    header('Location: ' . $destination);
    exit;
}

function loginEscape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

$error = '';
$email = '';
$role = (string) ($_GET['role'] ?? 'student');
if (!in_array($role, ['admin', 'lecturer', 'student'], true)) {
    $role = 'student';
}
$csrfToken = requireCsrfToken();
$next = (string) ($_GET['next'] ?? '');
if (!in_array($next, ['students.php', 'student_portal.php'], true)) {
    $next = '';
}

try {
    $pdo = db();
} catch (Throwable $exception) {
    error_log($exception->getMessage());
    $pdo = null;
    $error = 'Cannot connect to the database. Make sure MySQL is running and db.php is configured.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $pdo instanceof PDO) {
    $email = trim((string) ($_POST['email'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');
    $postedToken = (string) ($_POST['csrf_token'] ?? '');
    $role = (string) ($_POST['role'] ?? '');
    $next = (string) ($_POST['next'] ?? '');
    if (!in_array($next, ['students.php', 'student_portal.php'], true)) {
        $next = '';
    }

    if (!in_array($role, ['admin', 'lecturer', 'student'], true)) {
        $error = 'Choose a valid account type.';
    } elseif (!hash_equals($csrfToken, $postedToken)) {
        $error = 'Your sign-in form expired. Refresh this page and try again.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL) || $password === '') {
        $error = 'Enter a valid email address and password.';
    } elseif ($role === 'admin') {
        try {
            $statement = $pdo->prepare(
                'SELECT AdminID, fullName, email, passwordHash
                 FROM admin_account
                 WHERE email = :email
                 LIMIT 1'
            );
            $statement->execute(['email' => $email]);
            $account = $statement->fetch();

            if ($account && password_verify($password, (string) $account['passwordHash'])) {
                session_regenerate_id(true);
                unset($_SESSION['user_id'], $_SESSION['user_name'], $_SESSION['staff_designation']);
                $_SESSION['admin_id'] = (int) $account['AdminID'];
                $_SESSION['admin_name'] = (string) $account['fullName'];
                $_SESSION['user_name'] = (string) $account['fullName'];
                $_SESSION['user_role'] = 'admin';
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                header('Location: admin_portal.php');
                exit;
            }
        } catch (Throwable $exception) {
            error_log($exception->getMessage());
            $error = 'Administrator sign-in is unavailable. Ensure the database is configured and run admin_migration.sql if this is an existing database.';
        }
        if ($error === '') {
            $error = 'Email or password is incorrect. Check your account details and try again.';
        }
    } else {
        $statement = $pdo->prepare(
                'SELECT u.UserID, u.firstName, u.lastName, u.email, u.passwordHash,
                    s.UserID AS staff_id, s.designation, st.RegNumber AS student_registration
             FROM `user` u
                 LEFT JOIN staff s ON s.UserID = u.UserID
                 LEFT JOIN student st ON st.UserID = u.UserID
             WHERE u.email = :email
             LIMIT 1'
        );
        $statement->execute(['email' => $email]);
        $account = $statement->fetch();

        $hasSelectedRole = $account && (
            ($role === 'lecturer' && $account['staff_id'] !== null)
            || ($role === 'student' && $account['student_registration'] !== null)
        );
        if ($hasSelectedRole
            && password_verify($password, (string) $account['passwordHash'])) {
            session_regenerate_id(true);
            $_SESSION['user_id'] = (int) $account['UserID'];
            $_SESSION['user_name'] = trim($account['firstName'] . ' ' . $account['lastName']);
            unset($_SESSION['admin_id'], $_SESSION['admin_name']);
            $_SESSION['user_role'] = $role === 'lecturer' ? 'staff' : 'student';
            $_SESSION['staff_designation'] = (string) ($account['designation'] ?? '');
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
            $destination = $_SESSION['user_role'] === 'staff' ? 'students.php' : 'student_portal.php';
            if (($destination === 'students.php' && $next === 'students.php')
                || ($destination === 'student_portal.php' && $next === 'student_portal.php')) {
                $destination = $next;
            }
            header('Location: ' . $destination);
            exit;
        }

        $error = 'Email or password is incorrect. Check your account details and try again.';
    }
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Sign in | MUBAS Records</title>
    <link rel="stylesheet" href="students.css">
    <link rel="stylesheet" href="login.css">
</head>
<body class="login-page">
    <main class="login-layout">
        <section class="login-brand-panel">
            <a class="brand login-brand" href="login.php"><img class="mubas-brand-logo" src="mubas-logo.png?v=2" width="39" height="39" alt="MUBAS logo"><span><strong>MUBAS</strong><small>RECORDS PORTAL</small></span></a>
            <div class="brand-message"><span class="brand-kicker">MUBAS RECORDS PORTAL</span><h1>Your academic<br>portal, all in one.</h1><p>Sign in to manage student records or view your personal academic profile.</p><div class="brand-decoration"><span></span><span></span><span></span><span></span><span></span><span></span><span></span><span></span><span></span></div></div>
            <div class="brand-bottom">Malawi University of Business and Applied Sciences<br><span>STAFF &amp; STUDENT ACCESS</span></div>
        </section>
        <section class="login-form-panel">
            <div class="login-card-wrap">
                <div class="mobile-brand"><img class="mubas-brand-logo" src="mubas-logo.png?v=2" width="39" height="39" alt="MUBAS logo"><strong>MUBAS <small>RECORDS PORTAL</small></strong></div>
                <p class="eyebrow">WELCOME BACK</p>
                <h2>Sign in to your account</h2>
                <p class="login-subtitle">Choose your account type, then enter your email and password.</p>
                <?php if ($error !== ''): ?><div class="login-error" role="alert"><?= loginEscape($error) ?></div><?php endif; ?>
                <form method="post" action="login.php" class="login-form">
                    <input type="hidden" name="csrf_token" value="<?= loginEscape($csrfToken) ?>">
                    <input type="hidden" name="next" value="<?= loginEscape($next) ?>">
                    <label class="login-field"><span>Sign in as</span><span class="input-wrap"><select name="role" required><option value="student"<?= $role === 'student' ? ' selected' : '' ?>>Student</option><option value="lecturer"<?= $role === 'lecturer' ? ' selected' : '' ?>>Lecturer</option><option value="admin"<?= $role === 'admin' ? ' selected' : '' ?>>Administrator</option></select></span></label>
                    <label class="login-field"><span>Email address</span><span class="input-wrap"><span class="field-icon">✉</span><input type="email" name="email" value="<?= loginEscape($email) ?>" placeholder="name@mubas.ac.mw" autocomplete="username" maxlength="100" required autofocus></span></label>
                    <label class="login-field"><span>Password</span><span class="input-wrap"><span class="field-icon">⌑</span><input type="password" name="password" placeholder="Enter your password" autocomplete="current-password" required><button type="button" class="toggle-password" aria-label="Show password">Show</button></span></label>
                    <button class="login-submit" type="submit">Sign in <span>→</span></button>
                </form>
                <p class="login-help">You will be taken to the portal for your selected account type.</p>
            </div>
            <footer class="login-footer">© <?= date('Y') ?> MUBAS · Student Records</footer>
        </section>
    </main>
<script>
document.querySelector('.toggle-password')?.addEventListener('click', function () {
    const input = this.closest('.input-wrap').querySelector('input');
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    this.textContent = show ? 'Hide' : 'Show';
    this.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
});
</script>
</body>
</html>
