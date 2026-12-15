<?php
// Deliberately insecure demo: the "session" cookie encodes state CLIENT-SIDE
// (base64, not a random server-side ID). Decoding it reveals a flag; this is
// the cookie/session lesson. A real app stores an opaque random ID instead.
$state = 'uid=1001;role=user;token=FLAG-COOKIE-c73f08ab';
setcookie('session', base64_encode($state), 0, '/');  // note: no HttpOnly/Secure/SameSite
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="generator" content="AcmePortal 2.3.1">
  <title>Acme Widgets - Customer Portal</title>
</head>
<body>
  <h1>Acme Widgets - Customer Portal</h1>
  <p>Sign in to manage your widget orders.</p>

  <!-- The hidden "role" field below is sent with every login. It should be set
       server-side, not trusted from the client. (Try changing it in a proxy.) -->
  <form action="/login.php" method="POST">
    <label>Username <input name="username" type="text"></label><br>
    <label>Password <input name="password" type="password"></label><br>
    <input type="hidden" name="role" value="user">
    <button type="submit">Sign in</button>
  </form>

  <!-- TODO before go-live: remove debug build banner (AcmePortal/2.3.1) -->
  <!-- health check endpoint: /api/status.php -->
  <footer><small>AcmePortal build 2.3.1</small></footer>
</body>
</html>
