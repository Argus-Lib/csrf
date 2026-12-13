<?php
declare(strict_types=1);
require __DIR__ . '/argus_csrf.php';
use ArgusCsrf\Csrf;
$v = json_decode(file_get_contents($argv[1]), true);
$fails = 0;
foreach ($v['signatures'] as $c) {
    if (Csrf::signNonce($c['secret'], $c['nonce']) !== $c['sig']) { echo "  FAIL {$c['nonce']}\n"; $fails++; }
}
echo $fails === 0 ? "CSRF (php): all signatures matched\n" : "CSRF (php): failures\n";
exit($fails === 0 ? 0 : 1);
