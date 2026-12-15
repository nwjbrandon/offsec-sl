<?php
// Health-check endpoint (referenced only in an HTML comment on the home page).
// It leaks a build token in a custom RESPONSE HEADER - found by reading the
// response headers (curl -I, or the browser Network tab), not the body.
header('Content-Type: application/json');
header('X-Debug-Token: FLAG-HEADER-5e9a2d41');
echo json_encode(['status' => 'ok', 'build' => '2.3.1']);
