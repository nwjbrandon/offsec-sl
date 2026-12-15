<?php
// Deliberately insecure demo: authorisation is decided from a CLIENT-supplied
// "role" field (POST body or cookie), never verified server-side. Flip it to
// "admin" - e.g. by intercepting the request in Burp/ZAP - to reach the flag.
header('Content-Type: text/html; charset=utf-8');

$role = $_POST['role'] ?? ($_COOKIE['role'] ?? 'user');

if ($role === 'admin') {
    echo "<h1>Administrator console</h1>";
    echo "<p>Welcome, administrator. Privileged area unlocked.</p>";
    echo "<p>FLAG-ADMIN-7d1c54ef</p>";
} else {
    http_response_code(401);
    echo "<h1>401 Unauthorized</h1>";
    echo "<p>Invalid credentials, or your account lacks the required role.</p>";
}
