<?php
// Catalogue search. VULNERABLE: $q is concatenated inside a quoted LIKE clause
// -> string injection. Crucially this page is BLIND: it never prints query
// results or database errors. It only tells you whether the query matched any
// rows ("Products found." vs "No products found."), which is a boolean oracle,
// and it will hang if you inject SLEEP(), which is a time-based oracle. Use it
// to exfiltrate data one bit at a time (e.g. the admin password hash).
require __DIR__ . '/db.php';
$conn = mysql_conn();

$q = isset($_GET['q']) ? $_GET['q'] : '';

echo page_header('Search');
echo "<h1>Search the catalogue</h1>";
echo "<form method='get'><input name='q' value='" . htmlspecialchars($q)
   . "' placeholder='product name'> <button>Search</button></form>";

if ($q !== '') {
    $sql = "SELECT id FROM products WHERE name LIKE '%$q%'";
    $res = $conn->query($sql);
    // No error is ever shown, and no row data is echoed - only the boolean.
    if ($res && $res->num_rows > 0) {
        echo "<p><strong>Products found.</strong></p>";
    } else {
        echo "<p>No products found.</p>";
    }
}
?>
</body></html>
