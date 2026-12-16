<?php
// Product detail page. VULNERABLE: $id is concatenated into the query with no
// quoting and no parameterisation -> numeric, in-band SQL injection (both
// error-based, because we print mysqli_error(), and UNION-based, because we
// render the returned columns). This is the page you use to enumerate the DB,
// read the secrets table, LOAD_FILE a server-side file, and write a webshell.
require __DIR__ . '/db.php';
$conn = mysql_conn();

$id = isset($_GET['id']) ? $_GET['id'] : '1';

// Four columns are selected; three of them (name, description, price) are
// rendered, so a UNION needs four columns and useful data goes in 2/3/4.
$sql = "SELECT id, name, description, price FROM products WHERE id = $id";

echo page_header('Product');
echo "<h1>Product detail</h1>";
echo "<p>Query: <code>" . htmlspecialchars($sql) . "</code></p>";

$res = $conn->query($sql);
if (!$res) {
    // Error-based injection: the raw database error is shown to the client.
    echo "<p class='err'>Database error: " . htmlspecialchars($conn->error) . "</p>";
} else {
    echo "<table><tr><th>Name</th><th>Description</th><th>Price</th></tr>";
    while ($row = $res->fetch_assoc()) {
        echo "<tr><td>" . htmlspecialchars((string)$row['name']) . "</td>"
           . "<td>" . htmlspecialchars((string)$row['description']) . "</td>"
           . "<td>" . htmlspecialchars((string)$row['price']) . "</td></tr>";
    }
    echo "</table>";
    if ($res->num_rows === 0) {
        echo "<p>No product with that id.</p>";
    }
}
?>
<hr>
<p><small>Try <a href="/product.php?id=1">?id=1</a> &hellip; <a href="/product.php?id=4">?id=4</a>.</small></p>
</body></html>
