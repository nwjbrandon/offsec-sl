<?php
// Vulnerable product search.
// Context: quoted string inside LIKE '%...%'. Errors are shown (error-based /
// UNION-based target). Results are reflected as a table (UNION outlet).
require __DIR__ . '/db.php';

echo page_header('Product Search');
?>
<form method="get" action="/">
  <input name="search" size="40" placeholder="search products..."
         value="<?php echo isset($_GET['search']) ? htmlspecialchars($_GET['search']) : ''; ?>">
  <button type="submit">Search</button>
</form>
<?php
if (isset($_GET['search'])) {
    $search = $_GET['search'];
    // INTENTIONALLY VULNERABLE: user input concatenated straight into SQL.
    $sql = "SELECT name, description, price FROM products WHERE name LIKE '%$search%'";
    try {
        $pdo = db();
        $stmt = $pdo->query($sql);
        $rows = $stmt->fetchAll(PDO::FETCH_NUM);
        if (!$rows) {
            echo "<p>No products matched.</p>";
        } else {
            echo "<table><tr><th>Name</th><th>Description</th><th>Price</th></tr>";
            foreach ($rows as $r) {
                echo "<tr>";
                foreach ([0, 1, 2] as $c) {
                    echo "<td>" . htmlspecialchars((string)($r[$c] ?? '')) . "</td>";
                }
                echo "</tr>";
            }
            echo "</table>";
        }
    } catch (PDOException $e) {
        // Verbose error returned to the client (error-based signal / dialect fingerprint).
        echo "<div class='err'>SQL error: " . htmlspecialchars($e->getMessage()) . "</div>";
    }
}
echo "</body></html>";
