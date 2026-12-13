<?php
declare(strict_types=1);

function requireMailSupport(): void {
    ensure(extension_loaded('openssl') && function_exists('openssl_encrypt') && function_exists('openssl_decrypt')
        && function_exists('stream_socket_client') && function_exists('stream_socket_enable_crypto'),
        'Для SMTP включите PHP OpenSSL и исходящие соединения через stream_socket_client.');
}

function smtpContext(array $settings): string {
    $values = [$settings['host'], $settings['port'], $settings['mode'], $settings['login']];
    return '[' . implode(', ', array_map(fn($v)=>json_encode($v, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), $values)) . ']';
}

function sealPassword(array $settings, string $password): string {
    requireMailSupport();
    $nonce = random_bytes(12);
    $cipher = openssl_encrypt($password,'aes-256-gcm',hash_hmac('sha256','smtp/v1',siteKey(),true),
        OPENSSL_RAW_DATA,$nonce,$tag,smtpContext($settings));
    ensure($cipher !== false && strlen($tag) === 16, 'Не удалось зашифровать пароль SMTP.');
    return base64_encode($nonce . $cipher . $tag);
}

function smtpPassword(array $settings): string {
    $data = base64_decode($settings['secret'],true);
    $error = 'Не удалось прочитать пароль SMTP. Введите его заново.';
    ensure($data !== false && strlen($data) > 28, $error);
    $password = openssl_decrypt(substr($data,12,-16),'aes-256-gcm',hash_hmac('sha256','smtp/v1',siteKey(),true),
        OPENSSL_RAW_DATA,substr($data,0,12),substr($data,-16),smtpContext($settings));
    ensure($password !== false, $error);
    return $password;
}

function smtpReply($socket, array $expected, string $failure): array {
    $lines = [];
    do {
        $line = @fgets($socket, 2049);
        ensure($line !== false && count($lines) < 64 && preg_match('/^(\d{3})([ -]?)([^\r\n]*)\r?\n$/D',$line,$parts) === 1,
            'Сервер SMTP не ответил или прислал некорректный ответ.');
        $code = (int)$parts[1];
        ensure(in_array($code,$expected,true), $failure . ' Код SMTP ' . $code . '.');
        $lines[] = strtoupper($parts[3]);
    } while ($parts[2] === '-');
    return $lines;
}

function smtpWrite($socket, string $data): void {
    $data .= "\r\n";
    while ($data !== '') {
        $n = @fwrite($socket, $data);
        ensure($n !== false && $n > 0, 'Соединение с SMTP прервано.');
        $data = substr($data,$n);
    }
}

function smtpHello($socket): array {
    smtpWrite($socket, 'EHLO [127.0.0.1]');
    return smtpReply($socket,[250],'Сервер не принял EHLO.');
}

function smtpLogin($socket, array $settings, array $capabilities): void {
    if ($settings['login'] === '') return;
    $methods = [];
    foreach ($capabilities as $line) {
        if (preg_match('/^AUTH[ =](.+)$/D',$line,$match)) $methods = array_merge($methods,explode(' ',$match[1]));
    }
    $password = smtpPassword($settings);
    $error = 'Сервер отклонил логин или пароль SMTP.';
    if (in_array('PLAIN',$methods,true)) {
        smtpWrite($socket,'AUTH PLAIN ' . base64_encode("\0" . $settings['login'] . "\0" . $password));
    } else {
        ensure(in_array('LOGIN',$methods,true), 'Сервер не поддерживает вход PLAIN или LOGIN через TLS.');
        smtpWrite($socket,'AUTH LOGIN');
        smtpReply($socket,[334],$error);
        smtpWrite($socket,base64_encode($settings['login']));
        smtpReply($socket,[334],$error);
        smtpWrite($socket,base64_encode($password));
    }
    smtpReply($socket,[235],$error);
}

function sendMailMessage(array $settings, string $recipient, string $title, string $body): void {
    requireMailSupport();
    $recipient = emailAddress($recipient);
    $sender = emailAddress($settings['sender']);
    $host = $settings['host'];
    $port = $settings['port'];
    ensure(filter_var($host,FILTER_VALIDATE_DOMAIN,FILTER_FLAG_HOSTNAME) && is_int($port) && $port >= 1 && $port <= 65535
        && in_array($settings['mode'],['tls','starttls'],true), 'Проверьте настройки SMTP.');
    $context = stream_context_create(['ssl'=>['peer_name'=>$host, 'verify_peer'=>true, 'verify_peer_name'=>true,
        'allow_self_signed'=>false, 'SNI_enabled'=>true]]);
    $socket = @stream_socket_client("tcp://$host:$port",$errno,$error,6,STREAM_CLIENT_CONNECT,$context);
    ensure($socket !== false, 'Нет подключения к SMTP. Проверьте адрес, порт и доступ хостинга к серверу.');
    try {
        stream_set_timeout($socket,6);
        $tlsError = 'Не удалось установить TLS. Проверьте порт, режим шифрования и сертификат SMTP.';
        if ($settings['mode'] === 'starttls') {
            smtpReply($socket,[220],$tlsError);
            ensure(in_array('STARTTLS',smtpHello($socket),true), 'Сервер не предлагает STARTTLS.');
            smtpWrite($socket,'STARTTLS');
            smtpReply($socket,[220],$tlsError);
        }
        $tls = STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
        ensure(@stream_socket_enable_crypto($socket,true,$tls) === true,$tlsError);
        if ($settings['mode'] === 'tls') smtpReply($socket,[220],$tlsError);
        smtpLogin($socket,$settings,smtpHello($socket));
        smtpWrite($socket,"MAIL FROM:<$sender>");
        smtpReply($socket,[250],'Сервер отклонил отправителя.');
        smtpWrite($socket,"RCPT TO:<$recipient>");
        smtpReply($socket,[250,251],'Сервер отклонил получателя.');
        smtpWrite($socket,'DATA');
        smtpReply($socket,[354],'Сервер не принял письмо.');
        preg_match_all('/.{1,12}/us',$title,$words);
        $subject = implode("\r\n ",array_map(fn($v)=>'=?UTF-8?B?' . base64_encode($v) . '?=', $words[0]));
        $id = bin2hex(random_bytes(16)) . strstr($sender,'@');
        $body = preg_replace('/\r\n?|\n/',"\r\n",$body);
        smtpWrite($socket,implode("\r\n",[
            'Date: ' . gmdate(DATE_RFC2822), "Message-ID: <$id>", "From: M.I.G.A. <$sender>", "To: <$recipient>",
            "Subject: $subject", 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=UTF-8',
            'Content-Transfer-Encoding: base64', '', chunk_split(base64_encode($body),76,"\r\n") . '.'
        ]));
        smtpReply($socket,[250],'Сервер не принял письмо.');
        @fwrite($socket,"QUIT\r\n");
    } finally {
        fclose($socket);
    }
}
