<?php

declare(strict_types=1);

require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/db.php';

$isLocalRequest = in_array((string) ($_SERVER['REMOTE_ADDR'] ?? ''), ['127.0.0.1', '::1'], true);
if (!$isLocalRequest) {
    http_response_code(403);
    exit('Initial password setup is only available from this computer.');
}

function setupEscape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

$error = '';
$success = '';
$csrfToken = requireCsrfToken();
$pdo = db();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email = trim((string) ($_POST['email'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');
    $confirmation = (string) ($_POST['password_confirmation'] ?? '');

    if (!hash_equals($csrfToken, (string) ($_POST['csrf_token'] ?? ''))) {
        $error = 'Your form session expired. Refresh and try again.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Select a valid account email address.';
    } elseif (strlen($password) < 8) {
        $error = 'Choose a password with at least 8 characters.';
    } elseif (!hash_equals($password, $confirmation)) {
        $error = 'The password confirmation does not match.';
    } else {
        $statement = $pdo->prepare(
                        'UPDATE `user` u
                         LEFT JOIN staff s ON s.UserID = u.UserID
                         LEFT JOIN student st ON st.UserID = u.UserID
             SET u.passwordHash = :password_hash
                         WHERE u.email = :email AND u.passwordHash = :placeholder
                             AND (s.UserID IS NOT NULL OR st.UserID IS NOT NULL)'
        );
        $statement->execute([
            'password_hash' => password_hash($password, PASSWORD_DEFAULT),
            'email' => $email,
            'placeholder' => 'hashed_pass',
        ]);

        if ($statement->rowCount() === 1) {
            $success = 'Password set. You can now sign in.';
        } else {
            $error = 'That account is not eligible for initial setup. It may already have a password; sign in or contact the administrator.';
        }
    }
}

$accounts = $pdo->query(
        "SELECT u.email, u.firstName, u.lastName,
                        CASE WHEN s.UserID IS NOT NULL THEN 'Staff' ELSE 'Student' END AS account_type,
                        s.designation, st.RegNumber
     FROM `user` u
         LEFT JOIN staff s ON s.UserID = u.UserID
         LEFT JOIN student st ON st.UserID = u.UserID
     WHERE u.passwordHash = 'hashed_pass'
             AND (s.UserID IS NOT NULL OR st.UserID IS NOT NULL)
     ORDER BY u.lastName, u.firstName"
)->fetchAll();
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Initial account setup | MUBAS Records</title>
    <link rel="stylesheet" href="students.css">
    <link rel="stylesheet" href="login.css">
</head>
<body class="login-page">
<main class="setup-card">
    <a class="brand setup-brand" href="login.php"><img class="mubas-brand-logo" src="mubas-logo.png?v=2" width="39" height="39" alt="MUBAS logo"><span><strong>MUBAS</strong><small>RECORDS PORTAL</small></span></a>
    <p class="eyebrow">ONE-TIME LOCAL SETUP</p>
    <h1>Set an account password</h1>
    <p class="login-subtitle">The imported database uses placeholder passwords. Choose your account and set a real password before signing in.</p>
    <?php if ($success !== ''): ?><div class="login-success" role="status"><?= setupEscape($success) ?> <a href="login.php">Go to sign in →</a></div><?php endif; ?>
    <?php if ($error !== ''): ?><div class="login-error" role="alert"><?= setupEscape($error) ?></div><?php endif; ?>
    <?php if (!$accounts): ?>
        <div class="login-success">No accounts remain with the database placeholder password. Please sign in or contact the administrator.</div>
    <?php else: ?>
        <form method="post" action="setup_staff_password.php" class="login-form">
            <input type="hidden" name="csrf_token" value="<?= setupEscape($csrfToken) ?>">
            <label class="login-field"><span>Account</span><span class="input-wrap"><span class="field-icon">✉</span><select name="email" required><option value="">Select account</option><?php foreach ($accounts as $account): ?><option value="<?= setupEscape($account['email']) ?>" <?= (($_POST['email'] ?? '') === $account['email']) ? 'selected' : '' ?>><?= setupEscape($account['firstName'] . ' ' . $account['lastName'] . ' · ' . $account['account_type'] . ' (' . $account['email'] . ')') ?></option><?php endforeach; ?></select></span></label>
            <label class="login-field"><span>New password</span><span class="input-wrap"><span class="field-icon">⌑</span><input type="password" name="password" minlength="8" autocomplete="new-password" required></span></label>
            <label class="login-field"><span>Confirm password</span><span class="input-wrap"><span class="field-icon">⌑</span><input type="password" name="password_confirmation" minlength="8" autocomplete="new-password" required></span></label>
            <button class="login-submit" type="submit">Set password <span>→</span></button>
        </form>
        <p class="setup-warning">This setup is restricted to localhost and only works for accounts still using the database's placeholder password.</p>
    <?php endif; ?>
    <a class="setup-back" href="login.php">← Back to sign in</a>
</main>
</body>
</html>
