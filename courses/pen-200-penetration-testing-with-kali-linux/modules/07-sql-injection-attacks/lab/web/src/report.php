<?php
// Regional reports page, backed by PostgreSQL. VULNERABLE: $region is
// concatenated inside a quoted clause -> string injection against a DIFFERENT
// DBMS. Use it to practise Postgres dialect: version(), ::text casts, ||
// concatenation, string_agg(), and the information_schema layout. Query errors
// are shown, so error-based and UNION-based extraction both work here.
require __DIR__ . '/db.php';

$region = isset($_GET['region']) ? $_GET['region'] : '';

echo page_header('Reports');
echo "<h1>Regional reports</h1>";
echo "<form method='get'><input name='region' value='" . htmlspecialchars($region)
   . "' placeholder='EMEA / APAC / AMER'> <button>Lookup</button></form>";

if ($region !== '') {
    $pdo = pg_conn();
    // Two columns selected and rendered -> a UNION needs two columns.
    $sql = "SELECT region, manager FROM regions WHERE region = '$region'";
    echo "<p>Query: <code>" . htmlspecialchars($sql) . "</code></p>";
    try {
        $stmt = $pdo->query($sql);
        echo "<table><tr><th>Region</th><th>Manager</th></tr>";
        foreach ($stmt as $row) {
            echo "<tr><td>" . htmlspecialchars((string)$row['region']) . "</td>"
               . "<td>" . htmlspecialchars((string)$row['manager']) . "</td></tr>";
        }
        echo "</table>";
    } catch (PDOException $e) {
        // Error-based injection: raw PostgreSQL error returned to the client.
        echo "<p class='err'>Database error: " . htmlspecialchars($e->getMessage()) . "</p>";
    }
}
?>
</body></html>
