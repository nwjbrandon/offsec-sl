<?php
// Acme Support portal - landing page. Links the four deliberately vulnerable
// features so the app is navigable in a browser + proxy. LAB ONLY.
header('Content-Type: text/html; charset=utf-8');
?>
<!DOCTYPE html>
<html lang="en">
<head><title>Acme Support Portal</title></head>
<body>
  <h1>Acme Support Portal</h1>
  <p>Internal self-service tools. (Intentionally vulnerable lab target - do not deploy.)</p>
  <ul>
    <li><a href="/include.php?file=pages/home.php">Home</a>
        &mdash; article viewer (loads <code>pages/&lt;file&gt;</code>)</li>
    <li><a href="/download.php?file=notes.txt">Download release notes</a>
        &mdash; file download (<code>download.php?file=</code>)</li>
    <li><a href="/ping.php?host=127.0.0.1">Connectivity check</a>
        &mdash; ping a host (<code>ping.php?host=</code>)</li>
    <li><a href="/upload.php">Upload avatar</a>
        &mdash; profile image upload (<code>upload.php</code>)</li>
  </ul>
  <!-- TODO before launch: config.php still has the support API key hard-coded. -->
  <hr>
  <small>Acme Widgets Inc. &middot; support build 2.3.1</small>
</body>
</html>
