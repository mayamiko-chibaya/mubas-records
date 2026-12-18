<?php

declare(strict_types=1);

require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/db.php';

$setupSecret = getenv('INITIAL_SETUP_TOKEN') ?: '';
if ($setupSecret === '') {
    http_response_code(404);
    exit('Initial setup is disabled.');
}

$error = '';
$success = '';
$csrfToken = requireCsrfToken();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !($_SESSION['initial_setup_authorized'] ?? false)) {
    $providedSecret = (string) ($_POST['setup_token'] ?? '');
    if ($providedSecret !== '' && hash_equals($setupSecret, $providedSecret)) {
        session_regenerate_id(true);
        $_SESSION['initial_setup_authorized'] = true;
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        header('Location: initial_setup.php');
        exit;
    }
    $error = 'The setup token is incorrect.';
}

$pdo = null;
$adminCount = 0;
$accounts = [];

if ($_SESSION['initial_setup_authorized'] ?? false) {
    try {
        $pdo = db();
        $adminCount = (int) $pdo->query('SELECT COUNT(*) FROM admin_account')->fetchColumn();
        $accounts = $pdo->query(
            "SELECT u.UserID, u.email, u.firstName, u.lastName,
                    CASE WHEN s.UserID IS NOT NULL THEN 'Lecturer' ELSE 'Student' END AS accountType
             FROM `user` u
             LEFT JOIN staff s ON s.UserID = u.UserID
             LEFT JOIN student st ON st.UserID = u.UserID
             WHERE u.passwordHash = 'hashed_pass'
               AND (s.UserID IS NOT NULL OR st.UserID IS NOT NULL)
             ORDER BY u.lastName, u.firstName"
        )->fetchAll();
    } catch (Throwable $exception) {
        error_log($exception->getMessage());
        http_response_code(503);
        exit('Database setup is unavailable. Check the Railway database variables and deployment logs.');
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_SESSION['initial_setup_authorized'] ?? false)) {
    if (!hash_equals($csrfToken, (string) ($_POST['csrf_token'] ?? ''))) {
        $error = 'The form expired. Refresh the page and try again.';
    } else {
        $action = (string) ($_POST['action'] ?? '');

        if ($action === 'create_admin' && $adminCount === 0) {
            $fullName = trim((string) ($_POST['fullName'] ?? ''));
            $email = trim((string) ($_POST['email'] ?? ''));
            $password = (string) ($_POST['password'] ?? '');
            $confirmation = (string) ($_POST['password_confirmation'] ?? '');

            if ($fullName === '' || mb_strlen($fullName) > 100) {
                $error = 'Enter your name (up to 100 characters).';
            } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 100) {
                $error = 'Enter a valid email address.';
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
                    $adminCount = 1;
                    $success = 'Administrator account created. You can now sign in as Administrator.';
                } catch (Throwable $exception) {
                    error_log($exception->getMessage());
                    $error = 'The administrator account could not be created. Check whether that email is already used.';
                }
            }
        } elseif ($action === 'set_user_password') {
            $accountId = filter_var($_POST['account_id'] ?? null, FILTER_VALIDATE_INT);
            $password = (string) ($_POST['password'] ?? '');
            $confirmation = (string) ($_POST['password_confirmation'] ?? '');

            if (!$accountId) {
                $error = 'Choose a student or lecturer account.';
            } elseif (strlen($password) < 8) {
                $error = 'Choose a password with at least 8 characters.';
            } elseif (!hash_equals($password, $confirmation)) {
                $error = 'The password confirmation does not match.';
            } else {
                $statement = $pdo->prepare(
                    "UPDATE `user` u
                     SET passwordHash = :password_hash
                     WHERE u.UserID = :user_id AND u.passwordHash = 'hashed_pass'
                       AND EXISTS (
                           SELECT 1 FROM student st WHERE st.UserID = u.UserID
                           UNION
                           SELECT 1 FROM staff s WHERE s.UserID = u.UserID
                       )"
                );
                $statement->execute([
                    'password_hash' => password_hash($password, PASSWORD_DEFAULT),
                    'user_id' => $accountId,
                ]);

                if ($statement->rowCount() === 1) {
                    $success = 'Password set. That account can now sign in.';
                    $accounts = $pdo->query(
                        "SELECT u.UserID, u.email, u.firstName, u.lastName,
                                CASE WHEN s.UserID IS NOT NULL THEN 'Lecturer' ELSE 'Student' END AS accountType
                         FROM `user` u
                         LEFT JOIN staff s ON s.UserID = u.UserID
                         LEFT JOIN student st ON st.UserID = u.UserID
                         WHERE u.passwordHash = 'hashed_pass'
                           AND (s.UserID IS NOT NULL OR st.UserID IS NOT NULL)
                         ORDER BY u.lastName, u.firstName"
                    )->fetchAll();
                } else {
                    $error = 'That account was not found or already has a password.';
                }
            }
        }
    }
}

function initialSetupEscape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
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
    <p class="eyebrow">ONE-TIME ACCOUNT SETUP</p>
    <h1>Prepare accounts for sign-in</h1>
    <?php if ($error !== ''): ?><div class="login-error" role="alert"><?= initialSetupEscape($error) ?></div><?php endif; ?>
    <?php if ($success !== ''): ?><div class="login-success" role="status"><?= initialSetupEscape($success) ?></div><?php endif; ?>

    <?php if (!($_SESSION['initial_setup_authorized'] ?? false)): ?>
        <p class="login-subtitle">Enter the temporary setup token configured in Railway to continue.</p>
        <form method="post" action="initial_setup.php" class="login-form">
            <label class="login-field"><span>Setup token</span><span class="input-wrap"><input type="password" name="setup_token" autocomplete="off" required></span></label>
            <button class="login-submit" type="submit">Continue <span>→</span></button>
        </form>
    <?php else: ?>
        <?php if ($adminCount === 0): ?>
            <h2>Create the first administrator</h2>
            <form method="post" action="initial_setup.php" class="login-form">
                <input type="hidden" name="csrf_token" value="<?= initialSetupEscape($csrfToken) ?>">
                <input type="hidden" name="action" value="create_admin">
                <label class="login-field"><span>Full name</span><span class="input-wrap"><input type="text" name="fullName" maxlength="100" required></span></label>
                <label class="login-field"><span>Email address</span><span class="input-wrap"><input type="email" name="email" maxlength="100" required></span></label>
                <label class="login-field"><span>Password (at least 12 characters)</span><span class="input-wrap"><input type="password" name="password" minlength="12" autocomplete="new-password" required></span></label>
                <label class="login-field"><span>Confirm password</span><span class="input-wrap"><input type="password" name="password_confirmation" minlength="12" autocomplete="new-password" required></span></label>
                <button class="login-submit" type="submit">Create administrator <span>→</span></button>
            </form>
        <?php else: ?>
            <p class="login-success">An administrator account already exists.</p>
        <?php endif; ?>

        <h2>Set student or lecturer passwords</h2>
        <?php if ($accounts): ?>
            <form method="post" action="initial_setup.php" class="login-form">
                <input type="hidden" name="csrf_token" value="<?= initialSetupEscape($csrfToken) ?>">
                <input type="hidden" name="action" value="set_user_password">
                <label class="login-field"><span>Account</span><span class="input-wrap"><select name="account_id" required><option value="">Choose account</option><?php foreach ($accounts as $account): ?><option value="<?= (int) $account['UserID'] ?>"><?= initialSetupEscape($account['firstName'] . ' ' . $account['lastName'] . ' · ' . $account['accountType'] . ' · ' . $account['email']) ?></option><?php endforeach; ?></select></span></label>
                <label class="login-field"><span>New password (at least 8 characters)</span><span class="input-wrap"><input type="password" name="password" minlength="8" autocomplete="new-password" required></span></label>
                <label class="login-field"><span>Confirm password</span><span class="input-wrap"><input type="password" name="password_confirmation" minlength="8" autocomplete="new-password" required></span></label>
                <button class="login-submit" type="submit">Set account password <span>→</span></button>
            </form>
        <?php else: ?>
            <p class="login-success">All imported student and lecturer accounts have passwords set.</p>
        <?php endif; ?>

        <p class="setup-warning">After setup, remove INITIAL_SETUP_TOKEN from Railway Variables and redeploy. Then sign in at <a href="login.php">the login page</a>.</p>
    <?php endif; ?>
</main>
</body>
</html>