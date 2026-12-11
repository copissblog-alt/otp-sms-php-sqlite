<?php
// Minimal login-by-SMS page. Replace send_sms() with your licensed Saudi SMS provider's API call.
declare(strict_types=1);
require __DIR__ . '/../src/Otp.php';
use Qeeid\Otp\Otp;

session_start();
$_SESSION['csrf'] ??= bin2hex(random_bytes(16));
$dataDir = __DIR__ . '/../data';                       // outside the web root
is_dir($dataDir) || mkdir($dataDir, 0770, true);
$otp = new Otp(new PDO("sqlite:$dataDir/otp.sqlite"));

function send_sms(string $phone, string $message): void
{
    // Example only: write to a log instead of sending. Your provider: an HTTPS POST with
    // your approved sender name (registered through the provider, classified as "service").
    file_put_contents(__DIR__ . '/../data/sms.log', date('c') . " $phone\n$message\n\n", FILE_APPEND);
}

$msg = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && hash_equals($_SESSION['csrf'], (string) ($_POST['csrf'] ?? ''))) {
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    if (isset($_POST['phone'])) {
        $r = $otp->request((string) $_POST['phone'], $ip, fn ($p, $m) => send_sms($p, $m), 'قيد', 'example.com');   // your site name and domain (not HTTP_HOST: the client controls it)
        $msg = ['sent' => 'أرسلنا الرمز.', 'wait' => 'انتظر دقيقة قبل طلب رمز جديد.', 'daily limit' => 'تجاوزت عدد الرموز اليوم.',
                'ip limit' => 'محاولات كثيرة، حاول لاحقاً.', 'bad phone' => 'رقم الجوال غير صحيح.'][$r];
        if ($r === 'sent') {
            $_SESSION['otp_phone'] = (string) $_POST['phone'];
        }
    } elseif (isset($_POST['code'], $_SESSION['otp_phone'])) {
        $r = $otp->verify($_SESSION['otp_phone'], (string) $_POST['code']);
        if ($r === 'ok') {
            session_regenerate_id(true);
            $_SESSION['user_phone'] = Otp::phone($_SESSION['otp_phone']);
            unset($_SESSION['otp_phone']);
        }
        $msg = ['ok' => 'تم تسجيل الدخول.', 'wrong' => 'الرمز غير صحيح.', 'expired' => 'انتهت صلاحية الرمز.',
                'too many tries' => 'محاولات كثيرة، اطلب رمزاً جديداً.', 'no code' => 'اطلب رمزاً أولاً.', 'bad phone' => 'رقم الجوال غير صحيح.'][$r];
    }
}
$h = fn ($s) => htmlspecialchars((string) $s, ENT_QUOTES);
?>
<!doctype html>
<html lang="ar" dir="rtl">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>الدخول برمز</title>
<style>body{font:17px/1.7 system-ui,sans-serif;max-width:380px;margin:32px auto;padding:0 16px}input,button{font-size:18px;padding:8px;width:100%;box-sizing:border-box;margin-top:6px}</style>
<?php if ($msg): ?><p><?= $h($msg) ?></p><?php endif ?>
<?php if (! empty($_SESSION['user_phone'])): ?>
  <p>مرحباً <?= $h($_SESSION['user_phone']) ?></p>
<?php elseif (empty($_SESSION['otp_phone'])): ?>
  <form method="post"><input type="hidden" name="csrf" value="<?= $h($_SESSION['csrf']) ?>">
    <label>رقم الجوال <input name="phone" type="tel" autocomplete="tel" placeholder="05XXXXXXXX" required></label>
    <button>أرسل الرمز</button></form>
<?php else: ?>
  <form method="post"><input type="hidden" name="csrf" value="<?= $h($_SESSION['csrf']) ?>">
    <!-- one-time-code: iPhone suggests the code from the SMS; WebOTP below does it on Android Chrome -->
    <label>الرمز <input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required></label>
    <button>دخول</button></form>
  <script>
    if ('OTPCredential' in window) {
      navigator.credentials.get({ otp: { transport: ['sms'] } })
        .then(c => { const i = document.querySelector('[name=code]'); i.value = c.code; i.form.submit(); })
        .catch(() => {});
    }
  </script>
<?php endif ?>
</html>
