<?php
// PEN-200 Module 07 lab - shared database connection helpers.
// Credentials come from environment variables set in docker-compose.yml.

function mysql_conn(): mysqli {
    $host = getenv('MYSQL_HOST') ?: 'db';
    $db   = getenv('MYSQL_DB')   ?: 'acmestore';
    $user = getenv('MYSQL_USER') ?: 'webuser';
    $pass = getenv('MYSQL_PASS') ?: 'webpass';

    // mysqli_report OFF so that query errors are returned (and printed by the
    // pages) instead of thrown - this is what makes error-based injection work.
    mysqli_report(MYSQLI_REPORT_OFF);
    $conn = @new mysqli($host, $user, $pass, $db);
    if ($conn->connect_errno) {
        http_response_code(503);
        exit('Database unavailable: ' . $conn->connect_error);
    }
    return $conn;
}

function pg_conn(): PDO {
    $host = getenv('PG_HOST') ?: 'pgdb';
    $db   = getenv('PG_DB')   ?: 'acmereports';
    $user = getenv('PG_USER') ?: 'reportuser';
    $pass = getenv('PG_PASS') ?: 'reportpass';
    $dsn  = "pgsql:host=$host;dbname=$db";
    // ERRMODE_EXCEPTION, caught by the page, so Postgres errors are shown too.
    return new PDO($dsn, $user, $pass, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
}

function page_header(string $title): string {
    return "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Acme Store - "
        . htmlspecialchars($title) . "</title>"
        . "<style>body{font-family:sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem}"
        . "nav a{margin-right:1rem}code,pre{background:#f3f3f3;padding:.1rem .3rem}"
        . ".err{color:#b00;white-space:pre-wrap}table{border-collapse:collapse}"
        . "td,th{border:1px solid #ccc;padding:.3rem .6rem}</style></head><body>"
        . "<nav><a href='/'>Home</a><a href='/product.php?id=1'>Products</a>"
        . "<a href='/search.php'>Search</a><a href='/report.php'>Reports</a>"
        . "<a href='/login.php'>Login</a></nav><hr>";
}
