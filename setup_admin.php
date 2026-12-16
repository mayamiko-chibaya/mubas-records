<?php

declare(strict_types=1);

require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/db.php';

if (!in_array((string) ($_SERVER['REMOTE_ADDR'] ?? ''), ['127.0.0.1', '::1'], true)) {
    http_response_code(403);
    exit('Initial administrator setup is only available from this computer.');
}

function setupAdminEscape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

$error = '';
$fullName = '';
$email = '';
$csrf = requireCsrfToken();

try {
    $pdo = db();
    $adminCount = (int) $pdo->query('SELECT COUNT(*) FROM admin_account')->fetchColumn();
} catch (Throwable $exception) {
    error_log($exception->getMessage());
    http_response_code(503);
    exit('Administrator setup is unavailable. Configure the database and run admin_migration.sql first.');
}

if ($adminCount > 0) {
    header('Location: login.php?role=admin');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $fullName = trim((string) ($_POST['fullName'] ?? ''));
    $email = trim((string) ($_POST['email'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');
    $confirmation = (string) ($_POST['password_confirmation'] ?? '');

    if (!hash_equals($csrf, (string) ($_POST['csrf_token'] ?? ''))) {
        $error = 'Your form session expired. Refresh this page and try again.';
    } elseif ($fullName === '' || mb_strlen($fullName) > 100) {
        $error = 'Enter your name (up to 100 characters).';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 100) {
        $error = 'Enter a valid email address (up to 100 characters).';
    } elseif (strlen($password) < 12) {
        $error = 'Choose a password with at least 12 characters.';
    } elseif (!hash_equals($password, $confirmation)) {
        $error = 'The password confirmation does not match.';
    } else {
        try {
            $statement = $pdo->prepare(
                'INSERT INTO admin_account (fullName, email, passwordHash)
                 VALUES (:name, :email, :password_hash)'
            );
            $statement->execute([
                'name' => $fullName,
                'email' => $email,
                'password_hash' => password_hash($password, PASSWORD_DEFAULT),
            ]);
            header('Location: login.php?role=admin&setup=complete');
            exit;
        } catch (PDOException $exception) {
            error_log($exception->getMessage());
            $error = $exception->getCode() === '23000'
                ? 'An administrator already exists or that email is already in use.'
                : 'The administrator account could not be created. Check the database and try again.';
        }
    }
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Initial administrator setup | MUBAS Records</title>
    <link rel="stylesheet" href="students.css">
    <link rel="stylesheet" href="login.css">
</head>
<body class="login-page">
<main class="setup-card">
    <a class="brand setup-brand" href="login.php?role=admin"><img class="mubas-brand-logo" src="mubas-logo.png?v=2" width="39" height="39" alt="MUBAS logo"><span><strong>MUBAS</strong><small>ADMIN PORTAL</small></span></a>
    <p class="eyebrow">ONE-TIME LOCAL SETUP</p>
    <h1>Create the first admin account</h1>
    <p class="login-subtitle">Create the first administrator account from this computer. Additional admins must be added by a signed-in administrator.</p>
    <?php if ($error !== ''): ?><div class="login-error" role="alert"><?= setupAdminEscape($error) ?></div><?php endif; ?>
    <form method="post" action="setup_admin.php" class="login-form">
        <input type="hidden" name="csrf_token" value="<?= setupAdminEscape($csrf) ?>">
        <label class="login-field"><span>Full name</span><span class="input-wrap"><input type="text" name="fullName" value="<?= setupAdminEscape($fullName) ?>" maxlength="100" autocomplete="name" required></span></label>
        <label class="login-field"><span>Email address</span><span class="input-wrap"><input type="email" name="email" value="<?= setupAdminEscape($email) ?>" maxlength="100" autocomplete="email" required></span></label>
        <label class="login-field"><span>Password (at least 12 characters)</span><span class="input-wrap"><input type="password" name="password" minlength="12" autocomplete="new-password" required></span></label>
        <label class="login-field"><span>Confirm password</span><span class="input-wrap"><input type="password" name="password_confirmation" minlength="12" autocomplete="new-password" required></span></label>
        <button class="login-submit" type="submit">Create admin account <span>→</span></button>
    </form>
    <a class="setup-back" href="login.php?role=admin">← Back to sign in</a>
</main>
</body>
</html>
