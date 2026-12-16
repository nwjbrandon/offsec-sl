<?php
require __DIR__ . '/db.php';
echo page_header('Home');
?>
<h1>Acme Store</h1>
<p>Welcome to the Acme Store demo portal. This application is intentionally
vulnerable and is for the PEN-200 Module 07 SQL injection lab only.</p>
<ul>
  <li><a href="/product.php?id=1">Browse a product</a> (numeric parameter, MySQL)</li>
  <li><a href="/search.php?q=widget">Search the catalogue</a> (string parameter, MySQL)</li>
  <li><a href="/report.php?region=EMEA">Regional reports</a> (string parameter, PostgreSQL)</li>
  <li><a href="/login.php">Customer login</a> (MySQL)</li>
</ul>
<p><small>All data is fictional. Do not run these techniques against systems you
do not own.</small></p>
</body></html>
