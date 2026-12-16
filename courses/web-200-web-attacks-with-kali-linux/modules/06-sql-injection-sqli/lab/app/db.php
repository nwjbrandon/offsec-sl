<?php
// Lab helper: open a PDO connection chosen by environment variables.
// The same application code runs against MySQL or PostgreSQL so you can
// compare dialects. This is deliberately insecure teaching code.
function db(): PDO {
    $driver = getenv('DB_DRIVER') ?: 'mysql';
    $host   = getenv('DB_HOST')   ?: '127.0.0.1';
    $port   = getenv('DB_PORT')   ?: ($driver === 'pgsql' ? '5432' : '3306');
    $name   = getenv('DB_NAME')   ?: 'shopdb';
    $user   = getenv('DB_USER')   ?: 'webapp';
    $pass   = getenv('DB_PASS')   ?: 'webapp_pw';

    if ($driver === 'pgsql') {
        $dsn = "pgsql:host=$host;port=$port;dbname=$name";
    } else {
        $dsn = "mysql:host=$host;port=$port;dbname=$name;charset=utf8mb4";
    }
    $pdo = new PDO($dsn, $user, $pass);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    return $pdo;
}

function db_driver(): string {
    return getenv('DB_DRIVER') ?: 'mysql';
}

function page_header(string $title): string {
    $drv = strtoupper(db_driver());
    return "<!doctype html><html><head><meta charset=utf-8><title>$title</title>"
        . "<style>body{font-family:sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem}"
        . "nav a{margin-right:1rem}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}"
        . ".err{background:#fee;border:1px solid #c00;padding:8px;white-space:pre-wrap}"
        . ".flag{background:#efe;border:1px solid #0a0;padding:8px;font-weight:bold}</style></head><body>"
        . "<nav><b>Backend: $drv</b> | <a href='/'>Search</a> <a href='/product.php?id=1'>Product</a> "
        . "<a href='/login.php'>Login</a></nav><h1>$title</h1>";
}
