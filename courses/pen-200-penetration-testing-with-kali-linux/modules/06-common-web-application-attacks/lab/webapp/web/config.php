<?php
// Application configuration. Loaded by the app on normal pages; defines no
// output, so include()ing it shows nothing. The secret below is recovered by
// reading this file's SOURCE via the php://filter LFI wrapper - that is the
// LFI flag. (Hard-coding secrets in source is itself the finding.)
$config = [
    'app_name'     => 'Acme Support Portal',
    'build'        => '2.3.1',
    // FLAG-LFI-5f6e7d8c  (recover by reading config.php source via php://filter)
    'support_api_key' => 'FLAG-LFI-5f6e7d8c',
];
