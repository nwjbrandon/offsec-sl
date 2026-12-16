<?php
// Vulnerable login — the AUTHENTICATION BYPASS target.
// The password is md5'd before it reaches the query (so it is awkward to inject
// through), but the username is concatenated raw. Errors are NOT shown.
require __DIR__ . '/db.php';
session_start();

$msg = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (isset($_POST['logout'])) {
        session_destroy();
        header('Location: /login.php');
        exit;
    }
    $u = $_POST['username'] ?? '';
    $p = $_POST['password'] ?? '';
    $hash = md5($p);
    // INTENTIONALLY VULNERABLE: username concatenated straight into SQL.
    $sql = "SELECT id, username, role FROM users WHERE username='$u' AND password='$hash'";
    try {
        $pdo = db();
        $row = $pdo->query($sql)->fetch(PDO::FETCH_ASSOC);
        if ($row) {
            $_SESSION['user'] = $row['username'];
            $_SESSION['role'] = $row['role'];
        } else {
            $msg = 'Invalid credentials.';
        }
    } catch (PDOException $e) {
        $msg = 'Invalid credentials.';
    }
}

echo page_header('Login');

if (isset($_SESSION['user'])) {
    echo "<p>Welcome, <b>" . htmlspecialchars($_SESSION['user']) . "</b> "
        . "(role: " . htmlspecialchars($_SESSION['role']) . ").</p>";
    if ($_SESSION['role'] === 'admin') {
        echo "<div class='flag'>Admin dashboard unlocked: WEB200{auth_bypass_e5f6}</div>";
    } else {
        echo "<p>Standard user dashboard. No admin flag here.</p>";
    }
    echo "<form method='post'><button name='logout' value='1'>Log out</button></form>";
} else {
    if ($msg) echo "<div class='err'>" . htmlspecialchars($msg) . "</div>";
    echo "<form method='post'>"
        . "<p>Username: <input name='username'></p>"
        . "<p>Password: <input name='password' type='password'></p>"
        . "<button type='submit'>Log in</button></form>";
}
echo "</body></html>";
