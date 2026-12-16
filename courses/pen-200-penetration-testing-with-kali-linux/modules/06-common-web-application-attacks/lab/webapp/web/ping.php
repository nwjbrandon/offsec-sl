<?php
// DELIBERATELY VULNERABLE: OS command injection (CWE-78).
// The 'host' parameter is concatenated into a shell command and run via
// shell_exec(), so shell metacharacters in the input are interpreted by
// /bin/sh. e.g.  ?host=127.0.0.1; cat /opt/secrets/cmdi.flag
// Output is reflected (in-band injection).
//
// Secure version: do not call a shell with concatenated input - validate 'host'
// as an IP/hostname and use an argument array (e.g. escapeshellarg, or exec
// with a fixed argv), never string concatenation into a shell.
header('Content-Type: text/plain; charset=utf-8');

$host = $_GET['host'] ?? '127.0.0.1';

echo "Pinging {$host} ...\n\n";
$out = shell_exec('ping -c 1 -W 1 ' . $host . ' 2>&1');   // <-- the vulnerable sink
echo $out;
