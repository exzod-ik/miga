<?php
declare(strict_types=1);

define('FTP_LAYOUT', is_file(__DIR__ . '/../index.php'));
const SECURITY_KEY = __DIR__ . '/../security.key';
const IDLE_SECONDS = 1800;
const SESSION_SECONDS = 43200;
const CHALLENGE_SECONDS = 300;

final class Throttled extends RuntimeException {
    public function __construct(public int $retry) {
        parent::__construct('Слишком много попыток. Повторите через ' . (int)ceil($retry / 60) . ' мин.');
    }
}

function securityHeaders(): void {
    header('Referrer-Policy: no-referrer');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Cross-Origin-Opener-Policy: same-origin');
    header('Cross-Origin-Resource-Policy: same-origin');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    header('Cache-Control: no-store');
    if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        header('Strict-Transport-Security: max-age=31536000');
}

function provisionSecurityKey(): void {
    if (!is_file(SECURITY_KEY)) {
        $old = umask(0077);
        try {
            $stream = fopen(SECURITY_KEY, 'xb');
            if (!$stream) throw new RuntimeException();
            try {
                if (fwrite($stream, random_bytes(32)) !== 32) throw new RuntimeException();
            } finally { fclose($stream); }
        } finally { umask($old); }
    }
    siteKey();
}

function siteKey(): string {
    static $key;
    if ($key === null) {
        $bytes = FTP_LAYOUT ? hex2bin((require CONFIG)['site_key']) : file_get_contents(SECURITY_KEY);
        if (!is_string($bytes) || strlen($bytes) !== 32) throw new RuntimeException();
        $key = $bytes;
    }
    return $key;
}

function origin(): string {
    return substr(hash_hmac('sha256', 'address/' . ($_SERVER['REMOTE_ADDR'] ?? 'local'), siteKey()), 0, 16);
}

function recordEvent(PDO $db, string $event, ?int $actor = null, ?int $target = null): void {
    sql($db, 'INSERT INTO miga_audit(created,event,actor,target_id,origin) VALUES(UTC_TIMESTAMP(),?,?,?,?)',
        [$event, $actor, $target, origin()]);
}

function bucketKey(string $scope, string $subject): string {
    return hash_hmac('sha256', "quota/$scope/$subject", siteKey(), true);
}

function throttle(PDO $db, string $scope, string $subject, int $limit, int $seconds): void {
    $key = bucketKey($scope, $subject);
    $now = time();
    sql($db, 'INSERT INTO miga_limits(bucket,hits,expires) VALUES(?,1,?) ON DUPLICATE KEY UPDATE
        hits=IF(expires<=?,1,LEAST(hits+1,1000000)), expires=IF(expires<=?, ?, expires)',
        [$key, $now + $seconds, $now, $now, $now + $seconds]);
    $row = sql($db, 'SELECT hits,expires FROM miga_limits WHERE bucket=?', [$key])->fetch();
    if ($row && $row['hits'] > $limit) {
        if ($row['hits'] === $limit + 1) recordEvent($db, 'limit.' . $scope);
        throw new Throttled(max(1, (int)$row['expires'] - $now));
    }
    if (random_int(1, 64) === 1) {
        sql($db, 'DELETE FROM miga_limits WHERE expires<=? LIMIT 500', [$now]);
        sql($db,'DELETE FROM miga_audit WHERE created < UTC_TIMESTAMP() - INTERVAL 90 DAY LIMIT 500');
    }
}

function resetAttempts(PDO $db, string $scope, int $id): void {
    sql($db, 'DELETE FROM miga_limits WHERE bucket=?', [bucketKey($scope, (string)$id)]);
}

function renewSession(array $values = []): void {
    $_SESSION = [];
    if (!session_regenerate_id(true)) throw new RuntimeException();
    $_SESSION = ['csrf'=>bin2hex(random_bytes(32))] + $values;
}

function sessionExpired(array $session, int $now): bool {
    return isset($session['user']) && (!isset($session['started'], $session['seen'], $session['epoch']) ||
        $now - $session['seen'] >= IDLE_SECONDS || $now - $session['started'] >= SESSION_SECONDS);
}

function signedInUser(PDO $db): ?array {
    if (!isset($_SESSION['user'])) return null;
    $user = sql($db, "SELECT u.id,u.name,u.admin,IFNULL(s.epoch,'') epoch,s.seed IS NOT NULL AS otp
        FROM miga_users u LEFT JOIN miga_security s ON s.user_id=u.id WHERE u.id=? AND u.state='active'",
        [$_SESSION['user']])->fetch();
    if (!$user || !hash_equals($user['epoch'], $_SESSION['epoch'])) {
        renewSession();
        return null;
    }
    $_SESSION['seen'] = time();
    return $user;
}

function totpSecret(int $id, string $seed): string {
    return substr(hash_hmac('sha256', "totp/$id/$seed", siteKey(), true), 0, 20);
}

function base32Secret(string $secret): string {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split($secret) as $byte) $bits .= sprintf('%08b', ord($byte));
    $result = '';
    foreach (str_split($bits, 5) as $group) $result .= $alphabet[bindec(str_pad($group, 5, '0'))];
    return $result;
}

function totp(string $secret, int $step): string {
    $hash = hash_hmac('sha1', pack('J', $step), $secret, true);
    $offset = ord($hash[19]) & 15;
    $number = unpack('N', substr($hash, $offset, 4))[1] & 0x7fffffff;
    return sprintf('%06d', $number % 1000000);
}

function acceptedStep(string $secret, string $code, int $last): ?int {
    if (!preg_match('/^[0-9]{6}$/D', $code)) return null;
    $now = intdiv(time(), 30);
    foreach ([$now, $now-1, $now+1] as $step)
        if ($step > $last && hash_equals(totp($secret, $step), $code)) return $step;
    return null;
}

function recoveryDigest(int $id, string $code): string {
    $normalized = strtoupper(str_replace(['-', ' '], '', $code));
    return hash_hmac('sha256', "recovery/$id/$normalized", siteKey());
}

function newRecoveryCodes(int $id): array {
    $codes = [];
    for ($i = 0; $i < 8; $i++) $codes[] = implode('-', str_split(strtoupper(bin2hex(random_bytes(10))), 5));
    $digests = array_map(fn($code) => recoveryDigest($id, $code), $codes);
    return [$codes,json_encode($digests, JSON_THROW_ON_ERROR)];
}

function verifyFactor(PDO $db, int $id, array $state, string $code): string {
    $step = acceptedStep(totpSecret($id, $state['seed']), $code, (int)$state['last_step']);
    if ($step !== null) {
        sql($db, 'UPDATE miga_security SET last_step=? WHERE user_id=?', [$step,$id]);
        return 'totp';
    }
    $digests = json_decode($state['recovery'], true, 4, JSON_THROW_ON_ERROR);
    $given = recoveryDigest($id, $code);
    foreach ($digests as $index=>$digest) {
        if (!hash_equals($digest, $given)) continue;
        unset($digests[$index]);
        sql($db, 'UPDATE miga_security SET recovery=? WHERE user_id=?',
            [json_encode(array_values($digests), JSON_THROW_ON_ERROR), $id]);
        return 'recovery';
    }
    throw new InvalidArgumentException('Код неверен или уже использован. Введите новый код.');
}

function checkPassword(PDO $db, string $name, string $password, ?int $expected = null): array {
    throttle($db, 'login-ip', origin(), 30, 900);
    $row = sql($db, "SELECT u.id,u.password_hash,IFNULL(s.epoch,'') epoch,s.seed IS NOT NULL AS otp
        FROM miga_users u LEFT JOIN miga_security s ON s.user_id=u.id WHERE u.name=? AND u.state='active'", [$name])->fetch();
    $id = $row ? (int)$row['id'] : null;
    if ($id !== null) throttle($db, 'password', (string)$id, 6, 900);
    if (!$row) password_hash('unused', PASSWORD_DEFAULT);
    $valid = $row && password_verify($password, $row['password_hash']);
    if (!$valid || strlen($password) > 72 || ($expected !== null && $id !== $expected)) {
        recordEvent($db, 'password.failed', $id);
        throw new InvalidArgumentException('Неверные данные или учётная запись не активирована');
    }
    resetAttempts($db, 'password', $id);
    return $row;
}

function factorAction(PDO $db, string $action, int $id, string $epoch, string $code, ?string $seed = null): array {
    throttle($db, 'factor', (string)$id, 6, 600);
    $codes = [];
    $db->beginTransaction();
    try {
        ensure((bool)sql($db, "SELECT id FROM miga_users WHERE id=? AND state='active' FOR UPDATE", [$id])->fetchColumn());
        $state = sql($db, 'SELECT * FROM miga_security WHERE user_id=? FOR UPDATE', [$id])->fetch();
        ensure(hash_equals($state['epoch'] ?? '', $epoch), 'Настройки изменились. Войдите заново.');
        if ($action === 'enable') {
            ensure($seed !== null && !isset($state['seed']));
            $step = acceptedStep(totpSecret($id, $seed), $code, -1);
            ensure($step !== null, 'Проверьте код и время на телефоне.');
            [$codes,$digests] = newRecoveryCodes($id);
            $epoch = bin2hex(random_bytes(16));
            sql($db, 'INSERT INTO miga_security(user_id,epoch,seed,last_step,recovery) VALUES(?,?,?,?,?)
                ON DUPLICATE KEY UPDATE epoch=?,seed=?,last_step=?,recovery=?',
                [$id,$epoch,$seed,$step,$digests,$epoch,$seed,$step,$digests]);
        } else {
            ensure(isset($state['seed']) && in_array($action, ['verify','disable','replace'], true));
            $method = verifyFactor($db, $id, $state, $code);
            if ($method === 'recovery') recordEvent($db, 'recovery.used', $id);
            if ($action !== 'verify') {
                $epoch = bin2hex(random_bytes(16));
                if ($action === 'replace') {
                    [$codes,$digests] = newRecoveryCodes($id);
                    sql($db, 'UPDATE miga_security SET epoch=?, recovery=? WHERE user_id=?', [$epoch,$digests,$id]);
                } else {
                    sql($db, "UPDATE miga_security SET epoch=?,seed=NULL,last_step=-1,recovery='[]' WHERE user_id=?", [$epoch,$id]);
                }
            }
        }
        recordEvent($db, 'factor.' . $action, $id);
        resetAttempts($db, 'factor', $id);
        $db->commit();
        return [$epoch,$codes];
    } catch (Throwable $e) {
        if ($db->inTransaction()) $db->rollBack();
        if ($e instanceof InvalidArgumentException) recordEvent($db, 'factor.failed', $id);
        throw $e;
    }
}
