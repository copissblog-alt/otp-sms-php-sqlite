<?php
declare(strict_types=1);

namespace Qeeid\Otp;

/**
 * One-time codes by SMS, stored in SQLite.
 *
 * Every limit closes a door — and every SMS costs money:
 *   ttl       a code lives 5 minutes
 *   tries     5 wrong guesses kill the code (no walking through 1,000,000 combinations)
 *   cooldown  60 s before "resend" (no burning credit with repeated taps)
 *   daily     10 codes per phone per day (no using your site to spam someone else's phone)
 *   ipHourly  20 codes per IP per hour (the daily limit protects a phone, not your balance
 *             against someone trying a thousand phones)
 * Codes are random_int() (rand/mt_rand are predictable), kept as 6-character text
 * (about 1 in 10 starts with 0) and stored only as a password_hash().
 */
final class Otp
{
    private array $o;

    public function __construct(private \PDO $db, array $options = [])
    {
        $this->o = $options + ['ttl' => 300, 'tries' => 5, 'cooldown' => 60, 'daily' => 10, 'ipHourly' => 20, 'digits' => 6];
        $db->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
        $db->exec('PRAGMA busy_timeout = 5000');
        $db->exec('PRAGMA journal_mode = WAL');            // readers never block the writer
        $db->exec('CREATE TABLE IF NOT EXISTS otp (
            id INTEGER PRIMARY KEY, phone TEXT NOT NULL, ip TEXT, hash TEXT NOT NULL,
            tries INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0)');
        $db->exec('CREATE INDEX IF NOT EXISTS otp_phone ON otp(phone, created)');
        $db->exec('CREATE INDEX IF NOT EXISTS otp_ip ON otp(ip, created)');
    }

    /**
     * @param callable(string $phone, string $message, string $code): void $sendSms your provider call
     * @return 'sent'|'bad phone'|'wait'|'daily limit'|'ip limit'
     */
    public function request(string $phone, string $ip, callable $sendSms, string $site, string $domain, ?int $now = null): string
    {
        $phone = self::phone($phone);
        if ($phone === null) {
            return 'bad phone';
        }
        $now ??= time();
        $this->db->exec('BEGIN IMMEDIATE');                 // one writer: limits can't be raced
        try {
            $q = $this->db->prepare('SELECT MAX(created), SUM(created > ?) FROM otp WHERE phone = ?');
            $q->execute([$now - 86400, $phone]);
            [$last, $today] = $q->fetch(\PDO::FETCH_NUM);
            $q->closeCursor();
            if ($last !== null && $now - (int) $last < $this->o['cooldown']) {
                $this->db->exec('ROLLBACK');
                return 'wait';
            }
            if ((int) $today >= $this->o['daily']) {
                $this->db->exec('ROLLBACK');
                return 'daily limit';
            }
            $q = $this->db->prepare('SELECT COUNT(*) FROM otp WHERE ip = ? AND created > ?');
            $q->execute([$ip, $now - 3600]);
            if ((int) $q->fetchColumn() >= $this->o['ipHourly']) {
                $this->db->exec('ROLLBACK');
                return 'ip limit';
            }
            $code = str_pad((string) random_int(0, 10 ** $this->o['digits'] - 1), $this->o['digits'], '0', STR_PAD_LEFT);
            $this->db->prepare('UPDATE otp SET used = 1 WHERE phone = ? AND used = 0')->execute([$phone]);   // older codes die
            $this->db->prepare('INSERT INTO otp (phone, ip, hash, created) VALUES (?, ?, ?, ?)')
                ->execute([$phone, $ip, password_hash($code, PASSWORD_DEFAULT), $now]);
            $this->db->exec('COMMIT');
        } catch (\Throwable $e) {
            $this->db->exec('ROLLBACK');
            throw $e;
        }
        $sendSms($phone, self::message($code, $site, $domain, intdiv($this->o['ttl'], 60)), $code);
        return 'sent';
    }

    /** @return 'ok'|'bad phone'|'no code'|'expired'|'too many tries'|'wrong' */
    public function verify(string $phone, string $code, ?int $now = null): string
    {
        $phone = self::phone($phone);
        if ($phone === null) {
            return 'bad phone';
        }
        $code = strtr(trim($code), ['٠' => '0', '١' => '1', '٢' => '2', '٣' => '3', '٤' => '4', '٥' => '5', '٦' => '6', '٧' => '7', '٨' => '8', '٩' => '9']);
        $now ??= time();
        $q = $this->db->prepare('SELECT id, hash, created FROM otp WHERE phone = ? AND used = 0 ORDER BY created DESC LIMIT 1');
        $q->execute([$phone]);
        $row = $q->fetch(\PDO::FETCH_ASSOC);
        $q->closeCursor();                                   // release the read lock before writing
        if (! $row) {
            return 'no code';
        }
        if ($now - (int) $row['created'] > $this->o['ttl']) {
            return 'expired';
        }
        // take a try BEFORE checking: parallel guesses can't get more than `tries` checks
        $take = $this->db->prepare('UPDATE otp SET tries = tries + 1 WHERE id = ? AND tries < ? AND used = 0');
        $take->execute([$row['id'], $this->o['tries']]);
        if ($take->rowCount() === 0) {
            return 'too many tries';
        }
        if (! preg_match('/^[0-9]{' . $this->o['digits'] . '}$/', $code) || ! password_verify($code, $row['hash'])) {
            return 'wrong';
        }
        $use = $this->db->prepare('UPDATE otp SET used = 1 WHERE id = ? AND used = 0');
        $use->execute([$row['id']]);
        return $use->rowCount() ? 'ok' : 'no code';      // a code works once, even under races
    }

    /**
     * CST rules: say why the code was sent and from whom, nothing promotional. The last line is
     * WebOTP: Chrome on Android offers the code only on @domain, never on a look-alike page.
     */
    public static function message(string $code, string $site, string $domain, int $minutes = 5): string
    {
        return "رمز تسجيل الدخول إلى $site: $code\nصالح $minutes دقائق، ولا تشاركه مع أحد.\n\n@$domain #$code";
    }

    /** Saudi mobile in any common form (Arabic-Indic digits too) -> +9665XXXXXXXX, else null */
    public static function phone(string $in): ?string
    {
        $s = strtr($in, ['٠' => '0', '١' => '1', '٢' => '2', '٣' => '3', '٤' => '4', '٥' => '5', '٦' => '6', '٧' => '7', '٨' => '8', '٩' => '9']);
        $s = (string) preg_replace('/^(\+|00)/', '', (string) preg_replace('/[\s\-().\x{200E}\x{200F}]/u', '', $s));
        if (preg_match('/^(?:9665|05|5)([0-9]{8})$/', $s, $m)) {
            return '+9665' . $m[1];
        }
        return null;
    }

    /** Delete old rows (run daily from cron). */
    public function prune(int $olderThanDays = 7): int
    {
        return $this->db->exec('DELETE FROM otp WHERE created < ' . (time() - $olderThanDays * 86400));
    }
}
