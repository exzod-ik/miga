<?php
declare(strict_types=1);

function reauthenticationFields(array $user): void {
    passwordField();
    if ($user['otp']) codeField(true);
}

function newPasswordFields(): void {
    echo '<label>Новый пароль<input type="password" name="new_password" autocomplete="new-password" required></label>',
        '<small>От 12 до 72 байт. Кириллические буквы занимают по два байта.</small>',
        '<label>Повторите новый пароль<input type="password" name="repeat" autocomplete="new-password" required></label>';
}

function recoveryPage(PDO $db, string $page): void {
    echo '<a class="back" href="?p=login">',icon('back'),'Ко входу</a>';
    if ($page === 'forgot') {
        echo '<h1>Забыли пароль?</h1>';
        if (empty(mailSettings($db)['enabled'])) {
            echo '<p>Отправка почты пока не настроена. Попросите администратора выдать одноразовую ссылку для смены пароля.</p>';
            return;
        }
        echo '<p>Укажите подтверждённую почту. Ссылка для смены пароля действует 15 минут.</p>';
        form('forgot');
        field('email','Электронная почта','email');
        captchaField('forgot');
        submit('Отправить ссылку');
        echo '<p>Если почта не привязана, обратитесь к администратору.</p>';
        return;
    }
    $reset = $page === 'reset';
    echo '<h1>', $reset ? 'Новый пароль' : 'Подтверждение почты','</h1><noscript>Для открытия ссылки включите JavaScript.</noscript>';
    if ($reset) echo '<p>После смены пароля все сеансы завершатся. Настройки второго фактора сохранятся.</p>';
    else echo '<p>Подтвердите адрес для восстановления пароля, только если вы сами запросили привязку почты.</p>';
    form($page);
    $token = $_POST['token'] ?? '';
    echo '<input type="hidden" name="token" value="',is_string($token) && preg_match('/^[a-f0-9]{64}$/D',$token) ? $token : '','">';
    if ($reset) newPasswordFields();
    submit($reset ? 'Сохранить новый пароль' : 'Подтвердить почту');
}

function profileRecovery(PDO $db, array $user): void {
    $contact = accountContact($db,(int)$user['id']);
    echo '<section class="panel protected"><h2>Пароль и почта</h2><p>',
        isset($contact['email']) ? 'Подтверждённый адрес · ' . h($contact['email']) : 'Подтверждённой почты пока нет.', '</p>';
    if (!empty(mailSettings($db)['enabled'])) {
        if (isset($contact['pending'])) echo '<p>Ожидает подтверждения · ',h($contact['pending']),'</p>';
        echo '<details><summary>',isset($contact['email']) ? 'Изменить почту' : 'Подтвердить почту','</summary>';
        form('bind-email');
        field('email','Почта для восстановления','email',$contact['pending'] ?? '');
        reauthenticationFields($user);
        submit('Отправить ссылку для подтверждения');
        echo '</details>';
    } else echo '<p>Для подтверждения почты администратору нужно настроить SMTP.</p>';
    echo '<details><summary>Сменить пароль</summary><p>После смены пароля потребуется войти заново на всех устройствах.</p>';
    form('change-password');
    reauthenticationFields($user);
    newPasswordFields();
    submit('Сменить пароль');
    echo '</details></section>';
}

function smtpSettings(PDO $db, array $user): void {
    $settings = mailSettings($db);
    $on = !empty($settings['enabled']);
    form('smtp-save');
    echo '<section class="panel"><h2>',icon('mail'),'Отправка почты</h2>',
        '<label class="mail-enabled"><input type="checkbox" name="enabled" value="1"', $on ? ' checked' : '','> Включить отправку писем</label>',
        '<div class="admin-fields">';
    field('base','HTTPS-адрес портала','url',$settings['base'] ?? '');
    field('sender','Адрес отправителя','email',$settings['sender'] ?? '');
    echo '</div><small>Адрес портала используется в письмах. Он должен открываться на устройствах пользователей.</small></section>',
        '<section class="panel"><h2>',icon('settings'),'Подключение к SMTP</h2><div class="admin-fields smtp-host">';
    field('host','Сервер SMTP','text',$settings['host'] ?? '');
    echo '<label>Порт<input type="number" name="port" min="1" max="65535" required value="',h($settings['port'] ?? 587),'"></label>';
    selectBox('mode','Шифрование',['starttls'=>'STARTTLS · обычно 587','tls'=>'TLS · обычно 465'],$settings['mode'] ?? 'starttls');
    echo '</div><div class="admin-fields">';
    field('login','Логин SMTP','text',$settings['login'] ?? '',false);
    echo '<label>Пароль SMTP<input name="smtp_password" type="password" autocomplete="new-password"></label></div>',
        '<small>',!empty($settings['secret']) ? 'Оставьте пароль пустым, чтобы сохранить его для прежнего подключения.' :
        'Если сервер не требует авторизации, оставьте логин и пароль SMTP пустыми.','</small></section>',
        '<section class="panel"><h2>',icon('shield'),'Подтверждение администратора</h2>',
        '<p>Введите данные своей учётной записи M.I.G.A.</p><div class="admin-fields">';
    reauthenticationFields($user);
    echo '</div><button>Сохранить настройки SMTP</button></section></form>',
        '<section class="panel"><h2>',icon('send'),'Проверить отправку</h2>';
    if (isset($settings['host'])) {
        echo '<p>Тестовое письмо использует сохранённые настройки.</p>';
        form('smtp-test');
        field('recipient','Получатель тестового письма','email');
        submit('Отправить тестовое письмо');
    } else echo '<p>Сначала сохраните настройки SMTP. После этого можно отправить тестовое письмо.</p>';
    echo '</section>';
}
