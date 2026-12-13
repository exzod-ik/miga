<?php
declare(strict_types=1);

require_once __DIR__ . '/captcha.php';

function loginSession(PDO $db, int $id, string $epoch, string $next): never {
    clearLoginFailures($db);
    recordEvent($db, 'login.success', $id);
    renewSession(['user'=>$id,'epoch'=>$epoch,'started'=>time(),'seen'=>time()]);
    go($next);
}

function handleAccount(PDO $db, string $action, ?array $user, int $version): void {
    if ($action === 'login') {
        $protect = $version >= 5 && captchaOptions($db)['login'];
        if ($protect && loginCaptchaRequired($db)) checkCaptcha('login');
        try {
            $row = checkPassword($db, trim(param('name')), param('password'));
        } catch (InvalidArgumentException $e) {
            if ($protect) loginFailed($db);
            throw $e;
        }
        $next = param('next') === 'publish' ? 'publish' : 'catalog';
        if ($row['otp']) {
            renewSession(['challenge'=>['user'=>(int)$row['id'],'epoch'=>$row['epoch'],
                'next'=>$next,'until'=>time()+CHALLENGE_SECONDS]]);
            go('verify');
        }
        loginSession($db, (int)$row['id'], $row['epoch'], $next);
    }
    if ($action === 'verify') {
        $challenge = $_SESSION['challenge'] ?? [];
        ensure(($challenge['until'] ?? 0) > time(), 'Время подтверждения истекло. Войдите заново.');
        $id = $challenge['user'];
        $protect = $version >= 5 && captchaOptions($db)['login'];
        if ($protect && !empty($challenge['retry']) && loginCaptchaRequired($db)) checkCaptcha('verify');
        try {
            [$epoch] = factorAction($db, 'verify', $id, $challenge['epoch'], trim(param('code')));
        } catch (InvalidArgumentException $e) {
            $_SESSION['challenge']['retry'] = true;
            if ($protect) loginFailed($db);
            throw $e;
        }
        loginSession($db, $id, $epoch, $challenge['next']);
    }
    if (!in_array($action, ['begin','cancel','enable','disable','replace'], true)) return;
    ensure($user !== null, 'Войдите в учётную запись');
    $id = (int)$user['id'];
    if ($action === 'cancel') {
        unset($_SESSION['enroll']);
        go('security');
    }
    if ($action !== 'enable') {
        $verified = checkPassword($db, $user['name'], param('password'), $id);
        ensure(hash_equals($user['epoch'], $verified['epoch']));
    }
    if ($action === 'begin') {
        ensure(!$user['otp']);
        $_SESSION['enroll'] = ['seed'=>bin2hex(random_bytes(16)),'until'=>time()+600];
        go('security');
    }
    $seed = null;
    if ($action === 'enable') {
        ensure(($_SESSION['enroll']['until'] ?? 0) > time(), 'Время настройки истекло. Начните заново.');
        $seed = $_SESSION['enroll']['seed'];
    }
    [$epoch,$codes] = factorAction($db, $action, $id, $user['epoch'], trim(param('code')), $seed);
    renewSession(['user'=>$id,'epoch'=>$epoch,'started'=>time(),'seen'=>time()]);
    if ($codes) $_SESSION['fresh_codes'] = $codes;
    go('security', match ($action) {
        'enable'=>'Двухфакторная аутентификация включена',
        'replace'=>'Прежние резервные коды отменены',
        'disable'=>'Двухфакторная аутентификация отключена'
    });
}

function codeField(bool $recovery): void {
    echo '<label>', $recovery ? 'Код из приложения или резервный код' : 'Шестизначный код',
        '<input name="code" type="text" autocomplete="one-time-code" spellcheck="false" autocapitalize="off" ',
        $recovery ? 'maxlength="24"' : 'inputmode="numeric" pattern="[0-9]{6}" maxlength="6"', ' required></label>';
}

function passwordField(): void {
    echo '<label>Текущий пароль<input type="password" name="password" autocomplete="current-password" required></label>';
}

function verificationPage(PDO $db, int $version): void {
    echo '<h1>Подтверждение входа</h1>';
    if (($_SESSION['challenge']['until'] ?? 0) <= time()) {
        echo '<p>Время подтверждения истекло.</p><a href="?p=login">Войти заново</a>';
        return;
    }
    echo '<p>Введите код из приложения-аутентификатора. На подтверждение входа есть 5 минут.</p>';
    form('verify');
    codeField(true);
    if ($version >= 5 && !empty($_SESSION['challenge']['retry']) && captchaOptions($db)['login'] && loginCaptchaRequired($db))
        captchaField('verify');
    submit('Войти');
    echo '<a href="?p=login">Вернуться к вводу пароля</a>';
}

function securityPage(PDO $db, ?array $user): void {
    ensure($user !== null, 'Войдите в учётную запись');
    $id = (int)$user['id'];
    echo '<h1>Безопасность</h1><p>Учётная запись · ',h($user['name']),'</p>';
    if (empty($_SESSION['fresh_codes']) && ($_SESSION['enroll']['until'] ?? 0) <= time()) profileRecovery($db,$user);
    echo '<section class="panel protected"><h2>Двухфакторная аутентификация</h2>';
    if (!empty($_SESSION['fresh_codes'])) {
        echo '<p><b>Сохраните резервные коды.</b> Они показываются один раз. Каждый заменяет код из приложения при одном входе или изменении настроек защиты.</p>',
            '<div class="recovery">';
        foreach ($_SESSION['fresh_codes'] as $code) echo '<code>',h($code),'</code>';
        unset($_SESSION['fresh_codes']);
        echo '</div><p>Храните коды отдельно от пароля.</p><a class="button" href="?p=security">Коды сохранены</a>';
    } elseif ($user['otp']) {
        $count = (int)sql($db, 'SELECT JSON_LENGTH(recovery) FROM miga_security WHERE user_id=?', [$id])->fetchColumn();
        echo '<p><b>Включена.</b> Осталось резервных кодов · ',$count,'</p>',
            '<p>Для изменения защиты подтвердите пароль и введите новый код. Остальные сеансы будут завершены.</p>';
        foreach (['replace'=>'Заменить резервные коды', 'disable'=>'Отключить второй фактор'] as $action=>$label) {
            echo '<details><summary>',$label,'</summary>';
            form($action);
            passwordField();
            codeField(true);
            submit($label);
            echo '</details>';
        }
    } elseif (($_SESSION['enroll']['until'] ?? 0) > time()) {
        $secret = base32Secret(totpSecret($id, $_SESSION['enroll']['seed']));
        echo '<p>Добавьте в приложение-аутентификатор учётную запись M.I.G.A. Введите ключ вручную и выберите код по времени (TOTP).</p>',
            '<code class="setup-key">',h($secret),'</code>',
            '<p>На настройку есть 10 минут. Храните ключ в секрете и не передавайте его другим людям.</p>';
        form('enable');
        codeField(false);
        submit('Подтвердить и включить');
        form('cancel');
        echo '<button class="secondary">Отменить настройку</button></form>';
    } else {
        echo '<p><b>Выключена.</b> При желании добавьте к паролю одноразовый код из приложения-аутентификатора.</p>',
            '<p>Сначала подтвердите пароль. Второй фактор включится только после проверки кода.</p>';
        form('begin');
        passwordField();
        submit('Настроить второй фактор');
    }
    echo '</section>';
}

function auditPage(PDO $db, ?array $user): void {
    ensure(!empty($user['admin']), 'Нет доступа');
    $events = [
        'login.success'=>'Вход', 'logout'=>'Выход', 'password.failed'=>'Неудачный вход или проверка пароля',
        'factor.failed'=>'Неверный второй фактор', 'factor.enable'=>'Включён второй фактор',
        'factor.disable'=>'Отключён второй фактор', 'factor.replace'=>'Заменены резервные коды',
        'factor.verify'=>'Подтверждён второй фактор', 'recovery.used'=>'Использован резервный код',
        'reset.request'=>'Запрошено восстановление', 'reset.admin'=>'Выдана ссылка на сброс',
        'password.change'=>'Пароль изменён', 'password.reset'=>'Пароль восстановлен', 'email.confirm'=>'Почта подтверждена',
        'smtp.save'=>'Настройки SMTP сохранены', 'smtp.test'=>'Тестовое письмо отправлено', 'mail.failed'=>'Ошибка отправки письма',
        'register'=>'Регистрация', 'settings'=>'Настройки изменены', 'invite'=>'Создано приглашение',
        'review.active'=>'Заявка одобрена', 'review.rejected'=>'Заявка отклонена',
        'publish'=>'Список опубликован', 'upgrade'=>'Обновлена база данных'
    ];
    echo '<a class="back" href="?p=admin">',icon('back'),'К управлению</a><h1>Журнал безопасности</h1>',
        '<p>Последние 100 событий. Время указано в UTC.</p><section class="panel audit">';
    $rows = sql($db,'SELECT a.created,a.event,a.target_id,a.origin,u.name FROM miga_audit a
        LEFT JOIN miga_users u ON a.actor=u.id ORDER BY a.id DESC LIMIT 100')->fetchAll();
    if (!$rows) echo '<p>Событий пока нет.</p>';
    foreach ($rows as $entry) {
        $label = $events[$entry['event']] ?? 'Превышен лимит · ' . substr($entry['event'], 6);
        echo '<div><time>',h($entry['created']),'</time><b>',h($label),
            $entry['target_id'] ? ' · №'.h($entry['target_id']) : '', '</b><span>',h($entry['name'] ?? '—'),'</span>',
            '<small>Источник · ',h($entry['origin']),'</small></div>';
    }
    echo '</section>';
}
