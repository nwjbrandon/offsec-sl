<?php
// Customer login. VULNERABLE: both fields are concatenated into the query, so
// the WHERE clause can be rewritten by the attacker -> authentication bypass.
// A successful login (or bypass) that lands on an 'admin' row prints the
// dashboard flag.
require __DIR__ . '/db.php';
$conn = mysql_conn();

echo page_header('Login');
echo "<h1>Customer login</h1>";

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $u = $_POST['username'] ?? '';
    $p = $_POST['password'] ?? '';

    // Passwords are stored as unsalted MD5 and compared after hashing the
    // supplied password. The injection lives in both $u and the hashed $p is
    // still concatenated, so classic payloads in `username` bypass the check.
    $ph = md5($p);
    $sql = "SELECT id, username, role FROM users "
         . "WHERE username = '$u' AND password_hash = '$ph'";
    echo "<p>Query: <code>" . htmlspecialchars($sql) . "</code></p>";

    $res = $conn->query($sql);
    if (!$res) {
        echo "<p class='err'>Database error: " . htmlspecialchars($conn->error) . "</p>";
    } elseif ($row = $res->fetch_assoc()) {
        echo "<p>Welcome back, <strong>" . htmlspecialchars((string)$row['username'])
           . "</strong> (role: " . htmlspecialchars((string)$row['role']) . ").</p>";
        if ($row['role'] === 'admin') {
            $d = $conn->query("SELECT flag FROM dashboard WHERE owner = 'admin'");
            $f = $d ? $d->fetch_assoc() : null;
            echo "<h2>Admin dashboard</h2>";
            echo "<p>Dashboard token: <code>"
               . htmlspecialchars((string)($f['flag'] ?? 'n/a')) . "</code></p>";
        }
    } else {
        echo "<p>Invalid credentials.</p>";
    }
}
?>
<form method="post">
  <p><input name="username" placeholder="username"></p>
  <p><input name="password" type="password" placeholder="password"></p>
  <p><button>Sign in</button></p>
</form>
</body></html>
