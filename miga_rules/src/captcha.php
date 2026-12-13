<?php
declare(strict_types=1);

require_once __DIR__ . '/captcha-image.php';

function captchaOptions(PDO $db): array {
    return sql($db, 'SELECT registration,login FROM miga_captcha WHERE id=1')->fetch();
}

function loginCaptchaRequired(PDO $db): bool {
    return (bool)sql($db, 'SELECT hits>=3 FROM miga_limits WHERE bucket=? AND expires>?',
        [bucketKey('captcha-login', origin()), time()])->fetchColumn();
}

function loginFailed(PDO $db): void {
    throttle($db, 'captcha-login', origin(), 1000000, 900);
}

function clearLoginFailures(PDO $db): void {
    sql($db, 'DELETE FROM miga_limits WHERE bucket=?', [bucketKey('captcha-login', origin())]);
}

function newCaptcha(string $purpose): string {
    $id = bin2hex(random_bytes(16));
    $_SESSION['captchas'][$id] = ['purpose'=>$purpose];
    if (count($_SESSION['captchas']) > 8) array_shift($_SESSION['captchas']);
    return $id;
}

function issueCaptcha(string $id): string {
    $slot = $_SESSION['captchas'][$id] ?? null;
    ensure($slot !== null);
    $alphabet = array_keys(CAPTCHA_GLYPHS);
    $code = '';
    for ($i = 0; $i < 6; $i++) $code .= $alphabet[random_int(0, count($alphabet) - 1)];
    $_SESSION['captchas'][$id] = ['purpose'=>$slot['purpose'], 'until'=>time()+300,
        'digest'=>hash_hmac('sha256', $code, siteKey())];
    return $code;
}

function serveCaptcha(mixed $id): never {
    if (!is_string($id) || !isset($_SESSION['captchas'][$id])) {
        http_response_code(404);
        exit;
    }
    $code = issueCaptcha($id);
    session_write_close();
    header('Content-Type: image/png');
    echo captchaPng($code);
    exit;
}

function consumeCaptcha(string $purpose, string $id, string $input): void {
    $slot = $_SESSION['captchas'][$id] ?? null;
    unset($_SESSION['captchas'][$id]);
    ensure(($slot['until'] ?? 0) > time() && $slot['purpose'] === $purpose,
        'Срок действия картинки истёк. Введите новый код.');
    $code = strtoupper(trim($input));
    ensure(strlen($code) === 6 && hash_equals($slot['digest'], hash_hmac('sha256', $code, siteKey())),
        'Неверный код с картинки. Попробуйте ещё раз.');
}

function checkCaptcha(string $purpose): void {
    consumeCaptcha($purpose, param('captcha_id'), param('captcha'));
}

function captchaField(string $purpose): void {
    $id = newCaptcha($purpose);
    echo '<div class="captcha"><input type="hidden" name="captcha_id" value="',$id,'">',
        '<div><img width="224" height="68" src="?captcha=',$id,'" alt="Проверочный код">',
        '<button type="button" class="secondary" hidden>Обновить</button></div>',
        '<label>Код с картинки<input name="captcha" autocomplete="off" autocapitalize="characters" spellcheck="false" ',
        'maxlength="6" required aria-describedby="captcha-help"></label>',
        '<small id="captcha-help">6 символов латиницей или цифрами. Регистр не важен. Код действует 5 минут.</small></div>';
}
