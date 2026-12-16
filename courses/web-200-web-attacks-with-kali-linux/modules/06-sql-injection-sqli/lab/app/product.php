<?php
// Vulnerable product lookup — the BLIND sink.
// Context: quoted string in WHERE id = '...'. No rows and no errors are ever
// shown; the page returns only one of two messages. This is a boolean oracle,
// and (because the DB still executes) a time-based oracle.
require __DIR__ . '/db.php';

echo page_header('Product Lookup');

$id = isset($_GET['id']) ? $_GET['id'] : '';
// INTENTIONALLY VULNERABLE: user input concatenated straight into SQL.
$sql = "SELECT id, name, price FROM products WHERE id = '$id'";
$available = false;
try {
    $pdo = db();
    $row = $pdo->query($sql)->fetch(PDO::FETCH_NUM);
    $available = ($row !== false);
} catch (PDOException $e) {
    // Blind: swallow the error so nothing leaks to the client.
    $available = false;
}

echo "<p>Lookup id: " . htmlspecialchars((string)$id) . "</p>";
echo $available
    ? "<p><b>Product available.</b></p>"
    : "<p><b>No such product.</b></p>";
echo "</body></html>";
