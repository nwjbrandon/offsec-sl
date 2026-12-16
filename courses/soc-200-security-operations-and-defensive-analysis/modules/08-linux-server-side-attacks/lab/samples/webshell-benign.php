<?php
/*
 * SOC-200 Module 08 - BENIGN "webshell" MARKER for build-then-detect.
 *
 * This is NOT a working webshell. It is a detection decoy that has the SAME SHAPE as a real one
 * (an off-manifest .php in a served directory that runs a command on request) but is deliberately
 * declawed: it ignores any attacker input and only ever runs a fixed, harmless `echo`.
 *
 * Purpose: drop this into your lab web root so your auditd web-root watch fires on the CREATE,
 * your access log shows hits to an off-manifest filename, and your execve rule fires with a
 * php-fpm/nginx parent - letting you practise the detection WITHOUT shipping an exploit.
 *
 * It intentionally does NOT read $_GET / $_POST / $_REQUEST, so there is nothing to abuse.
 */

header('X-LABSIM-SSA: benign-webshell-marker');

// Fixed, input-free command. No user data reaches the shell. The marker string lets you grep for it.
$marker = 'LABSIM-SSA';
echo "benign webshell marker [$marker] - request received at " . gmdate('c') . "\n";

// This single, hard-coded call produces ONE auditd execve (parent = the web server) so you can
// see the "web server spawned a command" signal in your own telemetry. It runs `echo` only.
system('echo ' . escapeshellarg("LABSIM-SSA benign exec probe"));
?>
