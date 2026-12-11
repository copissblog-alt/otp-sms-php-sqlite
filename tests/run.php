<?php
declare(strict_types=1);
require __DIR__ . '/../src/Otp.php';
use Qeeid\Otp\Otp;

$pass = 0; $fail = 0;
function ok(bool $c, string $m): void { global $pass, $fail; if ($c) { $pass++; } else { $fail++; echo "FAIL: $m\n"; } }

$file = sys_get_temp_dir() . '/otp-test-' . getmypid() . '.sqlite';
@unlink($file);
$otp = new Otp(new PDO("sqlite:$file"));
$sent = []; $msgs = [];
$sms = function ($phone, $msg, $code) use (&$sent, &$msgs) { $sent[$phone] = $code; $msgs[] = $msg; };
$p = '٠٥٠١٢٣٤٥٦٧';                       // typed on an Arabic keyboard
$P = '+966501234567';
$t = 1_800_000_000;
$req = fn ($phone, $now, $ip = '10.0.0.1') => $otp->request($phone, $ip, $sms, 'قيد', 'qeeid.com', $now);

ok(Otp::phone('050-123-4567') === $P && Otp::phone('0112345678') === null, 'phone normalize');
ok($req($p, $t) === 'sent', 'first request');
ok(preg_match('/^[0-9]{6}$/', $sent[$P]) === 1, 'six-digit text code');
ok(str_ends_with($msgs[0], "@qeeid.com #{$sent[$P]}") && str_contains($msgs[0], 'قيد'), 'message: site name + WebOTP line');
ok($req($p, $t + 30) === 'wait', 'resend within 60 s refused');
ok($otp->verify($p, $sent[$P] === '000000' ? '111111' : '000000', $t + 40) === 'wrong', 'wrong code');
ok($otp->verify($p, strtr($sent[$P], ['0' => '٠', '1' => '١', '2' => '٢', '3' => '٣', '4' => '٤', '5' => '٥', '6' => '٦', '7' => '٧', '8' => '٨', '9' => '٩']), $t + 41) === 'ok', 'right code (Arabic digits)');
ok($otp->verify($p, $sent[$P], $t + 42) === 'no code', 'a code works once');

// brute force: 5 wrong then even the right one is refused
ok($req($p, $t + 100) === 'sent', 'new code after cooldown');
for ($i = 0; $i < 5; $i++) { $otp->verify($p, sprintf('%06d', $i) === $sent[$P] ? '999999' : sprintf('%06d', $i), $t + 101); }
ok($otp->verify($p, $sent[$P], $t + 102) === 'too many tries', 'locked after 5 wrong guesses');

// expiry
$req($p, $t + 200);
ok($otp->verify($p, $sent[$P], $t + 200 + 301) === 'expired', 'expired after 5 minutes');

// daily limit (10 per phone per 24 h)
$last = '';
for ($i = 0; $i < 12; $i++) { $last = $req($p, $t + 300 + $i * 61); }
ok($last === 'daily limit', 'daily limit');

// IP limit (20 per hour) across many phones
$r = [];
for ($i = 0; $i < 25; $i++) { $r[] = $req(sprintf('05%08d', 10000000 + $i), $t + 90000, '10.9.9.9'); }
ok(count(array_keys($r, 'sent')) === 20 && end($r) === 'ip limit', 'IP limit: ' . json_encode(array_count_values($r)));

// stored hash, not the code
$h = (new PDO("sqlite:$file"))->query('SELECT hash FROM otp LIMIT 1')->fetchColumn();
ok(str_starts_with($h, '$2y$') && ! preg_match('/^[0-9]{6}$/', $h), 'stored as password_hash');

// 20 processes guess at the same moment: never more than 5 checks
$q = new Otp(new PDO("sqlite:$file"));
$now = time();
$q->request('0559999999', '10.1.1.1', $sms, 'قيد', 'qeeid.com', $now);
$code = $sent['+966559999999'];
$procs = [];
for ($i = 0; $i < 20; $i++) {
    $guess = sprintf('%06d', $i) === $code ? '999999' : sprintf('%06d', $i);
    $procs[] = proc_open(['php', '-r', 'require $argv[1]; echo (new Qeeid\Otp\Otp(new PDO("sqlite:" . $argv[2])))->verify("0559999999", $argv[3]);',
        __DIR__ . '/../src/Otp.php', $file, $guess], [1 => ['pipe', 'w']], $pipes[$i]);
}
$out = [];
foreach ($procs as $i => $pr) { $out[] = stream_get_contents($pipes[$i][1]); proc_close($pr); }
$c = array_count_values($out);
ok(($c['wrong'] ?? 0) === 5 && ($c['too many tries'] ?? 0) === 15, '20 parallel guesses: ' . json_encode($c));

foreach ([$file, "$file-wal", "$file-shm"] as $f) { @unlink($f); }
echo "passed $pass, failed $fail\n";
exit($fail ? 1 : 0);
