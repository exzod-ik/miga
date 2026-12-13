<?php
declare(strict_types=1);

require_once __DIR__ . '/smtp.php';

function emailAddress(string $email): string {
    $email = trim($email);
    ensure(strlen($email) <= 254 && filter_var($email, FILTER_VALIDATE_EMAIL) !== false &&
        !preg_match('/[^\x21-\x7e]|["\\\\]/', $email), 'Проверьте адрес электронной почты.');
    return $email;
}

function mailSettings(PDO $db): array {
    return json_decode(sql($db, 'SELECT settings FROM miga_smtp WHERE id=1')->fetchColumn(), true, 8, JSON_THROW_ON_ERROR);
}

function smtpConfiguration(array $old, array $input, string $password): array {
    if ($input['enabled']) requireMailSupport();
    $host = strtolower(trim($input['host']));
    $port = filter_var($input['port'], FILTER_VALIDATE_INT);
    $base = rtrim(trim($input['base']), '/');
    ensure(filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) && $port >= 1 && $port <= 65535,
        'Проверьте имя сервера и порт SMTP.');
    ensure(in_array($input['mode'], ['tls','starttls'], true));
    ensure(strlen($base) <= 512 && filter_var($base, FILTER_VALIDATE_URL) && parse_url($base, PHP_URL_SCHEME) === 'https'
        && parse_url($base, PHP_URL_USER) === null && parse_url($base, PHP_URL_QUERY) === null
        && parse_url($base, PHP_URL_FRAGMENT) === null, 'Укажите базовый HTTPS-адрес портала без параметров.');
    $login = trim($input['login']);
    ensure(preg_match('/^[\x21-\x7e]{0,254}$/D', $login) && preg_match('/^[\x20-\x7e]{0,512}$/D', $password),
        'Для SMTP используйте логин и пароль приложения в кодировке ASCII.');
    $settings = compact('host','port','base','login') + ['mode'=>$input['mode'],'sender'=>emailAddress($input['sender']),
        'enabled'=>$input['enabled'],'secret'=>''];
    if ($login === '') {
        ensure($password === '', 'Укажите логин SMTP.');
    } elseif ($password !== '') {
        $settings['secret'] = sealPassword($settings,$password);
    } else {
        foreach (['host','port','mode','login'] as $field)
            ensure(($old[$field] ?? null) === $settings[$field], 'Введите пароль для нового подключения SMTP.');
        ensure(!empty($old['secret']), 'Введите пароль SMTP.');
        $settings['secret'] = $old['secret'];
    }
    return $settings;
}

function sendAccountLink(PDO $db, array $settings, int $id, string $address, string $name, string $purpose, string $token): bool {
    $title = $purpose === 'reset' ? 'Смена пароля' : 'Подтверждение почты';
    $url = $settings['base'] . '/?p=' . $purpose . '#' . $token;
    $body = "$title для пользователя $name.\n\nОткройте ссылку в течение 15 минут.\n$url\n\n"
        . 'Если вы не запрашивали это действие, проигнорируйте письмо.';
    try {
        sendMailMessage($settings, $address, 'M.I.G.A. · ' . $title, $body);
        return true;
    } catch (Throwable) {
        recordEvent($db, 'mail.failed', null, $id);
        return false;
    }
}
