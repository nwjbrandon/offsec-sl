<?php
// DELIBERATELY VULNERABLE: directory / path traversal (CWE-22).
// The base directory is concatenated with raw user input and read back. A
// value such as ../../../../etc/passwd walks out of the base and discloses any
// file the web-server user can read. There is NO execution here - this is a
// read primitive only.
//
// Secure version: map 'file' to an allowlist of known names, or basename() it
// and verify realpath() stays inside $base.
header('Content-Type: text/plain; charset=utf-8');

$base = '/var/www/html/files/';
$file = $_GET['file'] ?? 'notes.txt';

$path = $base . $file;            // <-- the vulnerable concatenation (the sink's input)

if (@readfile($path) === false) { // <-- the sink
    http_response_code(404);
    echo "Could not read file: {$path}\n";
}
