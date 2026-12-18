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

$demoAccounts = [];
if ($pdo instanceof PDO) {
    try {
        $demoAccounts = $pdo->query(
            "SELECT 'student' AS account_role, u.UserID AS account_id,
                    CONCAT(u.firstName, ' ', u.lastName) AS account_name, u.email
             FROM `user` u INNER JOIN student st ON st.UserID = u.UserID
             UNION ALL
             SELECT 'lecturer', u.UserID, CONCAT(u.firstName, ' ', u.lastName), u.email
             FROM `user` u INNER JOIN staff s ON s.UserID = u.UserID
             UNION ALL
             SELECT 'admin', AdminID, fullName, email FROM admin_account
             ORDER BY account_name"
        )->fetchAll();
    } catch (Throwable $exception) {
        error_log($exception->getMessage());
        $error = 'Could not load demo accounts. Check the database setup and try again.';
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $pdo instanceof PDO) {
    $accountId = filter_var($_POST['account_id'] ?? null, FILTER_VALIDATE_INT) ?: 0;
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
    } elseif ($accountId < 1) {
        $error = 'Choose an account from the list.';
    } elseif ($role === 'admin') {
        $statement = $pdo->prepare(
            'SELECT AdminID, fullName FROM admin_account WHERE AdminID = :id LIMIT 1'
        );
        $statement->execute(['id' => $accountId]);
        $account = $statement->fetch();

        if ($account) {
            session_regenerate_id(true);
            unset($_SESSION['user_id'], $_SESSION['staff_designation']);
            $_SESSION['admin_id'] = (int) $account['AdminID'];
            $_SESSION['admin_name'] = (string) $account['fullName'];
            $_SESSION['user_name'] = (string) $account['fullName'];
            $_SESSION['user_role'] = 'admin';
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
            header('Location: admin_portal.php');
            exit;
        }
        $error = 'Choose an administrator account from the list.';
    } else {
        $roleJoin = $role === 'lecturer'
            ? 'LEFT JOIN staff s ON s.UserID = u.UserID'
            : 'LEFT JOIN student st ON st.UserID = u.UserID LEFT JOIN staff s ON s.UserID = u.UserID';
        $roleCheck = $role === 'lecturer' ? 's.UserID IS NOT NULL' : 'st.RegNumber IS NOT NULL';
        $statement = $pdo->prepare(
            "SELECT u.UserID, u.firstName, u.lastName, s.designation
             FROM `user` u
             $roleJoin
             WHERE u.UserID = :id AND $roleCheck
             LIMIT 1"
        );
        $statement->execute(['id' => $accountId]);
        $account = $statement->fetch();

        if ($account) {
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

        $error = 'Choose an account that matches the selected type.';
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
                <h2>Choose a demo account</h2>
                <p class="login-subtitle">Choose an account type and account to continue.</p>
                <?php if ($error !== ''): ?><div class="login-error" role="alert"><?= loginEscape($error) ?></div><?php endif; ?>
                <form method="post" action="login.php" class="login-form">
                    <input type="hidden" name="csrf_token" value="<?= loginEscape($csrfToken) ?>">
                    <input type="hidden" name="next" value="<?= loginEscape($next) ?>">
                    <label class="login-field"><span>Sign in as</span><span class="input-wrap"><select name="role" required><option value="student"<?= $role === 'student' ? ' selected' : '' ?>>Student</option><option value="lecturer"<?= $role === 'lecturer' ? ' selected' : '' ?>>Lecturer</option><option value="admin"<?= $role === 'admin' ? ' selected' : '' ?>>Administrator</option></select></span></label>
                    <label class="login-field"><span>Demo account</span><span class="input-wrap"><select name="account_id" required><option value="">Choose account</option><?php foreach ($demoAccounts as $account): ?><option value="<?= (int) $account['account_id'] ?>" data-role="<?= loginEscape($account['account_role']) ?>"><?= loginEscape($account['account_name'] . ' · ' . ucfirst($account['account_role']) . ' · ' . $account['email']) ?></option><?php endforeach; ?></select></span></label>
                    <button class="login-submit" type="submit">Sign in <span>→</span></button>
                </form>
                <p class="login-help">You will be taken to the portal for your selected account type.</p>
            </div>
            <footer class="login-footer">© <?= date('Y') ?> MUBAS · Student Records</footer>
        </section>
    </main>
<script>
document.querySelector('select[name="role"]')?.addEventListener('change', function () {
    const accountSelect = document.querySelector('select[name="account_id"]');
    if (!accountSelect) return;
    accountSelect.value = '';
    for (const option of accountSelect.options) {
        option.hidden = option.value !== '' && option.dataset.role !== this.value;
    }
});
document.querySelector('select[name="role"]')?.dispatchEvent(new Event('change'));
</script>
</body>
</html>
