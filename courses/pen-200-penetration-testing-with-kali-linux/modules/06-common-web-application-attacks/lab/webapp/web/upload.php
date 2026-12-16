<?php
// DELIBERATELY VULNERABLE: unrestricted file upload (CWE-434).
// The only check is the browser-reported Content-Type (the $_FILES['...']
// ['type'] field), which is attacker-controlled. Send a .php web shell while
// claiming type=image/jpeg and it is stored in /uploads/, which executes PHP.
// Then request /uploads/<name>?cmd=... to run commands.
//
// Secure version: validate with an extension ALLOWLIST and real content checks,
// re-encode images, store outside the web root, serve with the script handler
// removed, and use a random filename.
header('Content-Type: text/plain; charset=utf-8');

$destDir = __DIR__ . '/uploads/';
$allowedTypes = ['image/jpeg', 'image/png', 'image/gif'];

if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !isset($_FILES['avatar'])) {
    echo "Avatar upload. POST a file as form field 'avatar'.\n";
    echo "Example: curl -F 'avatar=@me.jpg;type=image/jpeg' http://<host>/upload.php\n";
    return;
}

$f = $_FILES['avatar'];

// The flawed check: trust the client-supplied MIME type only.
if (!in_array($f['type'], $allowedTypes, true)) {
    http_response_code(400);
    echo "Rejected: only image uploads are allowed (got type '{$f['type']}').\n";
    return;
}

$name = basename($f['name']);                 // keeps the original extension
$dest = $destDir . $name;

if (move_uploaded_file($f['tmp_name'], $dest)) {   // <-- the vulnerable sink
    echo "Saved avatar to /uploads/{$name}\n";
    echo "View it at: /uploads/{$name}\n";
} else {
    http_response_code(500);
    echo "Upload failed.\n";
}
