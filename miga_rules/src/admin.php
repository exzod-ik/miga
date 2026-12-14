<?php
declare(strict_types=1);

function adminPage(PDO $db, array $user, array $options): void {
    $sections = [
        'users'=>['users','Пользователи'],
        'settings'=>['settings','Настройки'],
        'smtp'=>['mail','Почта SMTP']
    ];
    $section = $_GET['section'] ?? 'users';
    if (!is_string($section) || !isset($sections[$section])) $section = 'users';
    $count = (int)sql($db,"SELECT COUNT(*) FROM miga_users WHERE state='pending' AND admin=0")->fetchColumn();
    echo '<h1>Управление репозиторием</h1><div class="admin">',
        '<aside class="panel admin-menu" aria-label="Разделы управления">';
    foreach ($sections as $key=>[$glyph,$title]) {
        echo '<a href="?p=admin&amp;section=',$key,'"', $key === $section ? ' aria-current="page"' : '',
            '>',icon($glyph),$title;
        if ($key === 'users' && $count) echo '<span class="pending-count">',$count,'</span>';
        echo '</a>';
    }
    echo '<hr><a href="?p=audit">',icon('shield'),'Журнал безопасности</a>',
        '<a href="?p=upgrade">',icon('update'),'Мастер обновления</a></aside><div class="admin-content">';
    match ($section) {
        'settings'=>portalSettings($db,$options),
        'smtp'=>smtpSettings($db,$user),
        default=>userManagement($db,$user,$options['registration'])
    };
    echo '</div></div>';
}

function portalSettings(PDO $db, array $options): void {
    $captcha = captchaOptions($db);
    form('settings');
    echo '<section class="panel"><h2>',icon('shield'),'Регистрация и вход</h2><div class="admin-fields">';
    selectBox('mode','Регистрация',MODES,$options['registration']);
    echo '<fieldset class="captcha-settings"><legend>Проверка по картинке (CAPTCHA)</legend>',
        '<input type="hidden" name="captcha_settings" value="1">';
    foreach (['registration'=>'При регистрации','login'=>'При входе после трёх ошибок за 15 минут'] as $key=>$label)
        echo '<label><input type="checkbox" name="captcha_',$key,'" value="1"', $captcha[$key] ? ' checked' : '', '> ',$label,'</label>';
    echo '</fieldset></div></section><section class="panel"><h2>',icon('download'),'Дистрибутивы</h2>',
        '<input type="hidden" name="release_settings" value="1">',
        '<p>Для проверки обновлений укажите версию, размер и SHA-256. Для простой ссылки оставьте все дополнительные поля пустыми.</p><div class="admin-fields">';
    foreach (CLIENTS as $key=>$label) {
        $release = publishedUpdate($options,$key);
        echo '<div><h3>',h($label),'</h3><button class="secondary" type="button" data-release="',$key,'">Заполнить из GitHub</button>';
        field($key,'Ссылка на скачивание','url',$options[$key.'_url'],false);
        field($key.'_version','Версия','text',$release['version'] ?? '',false);
        field($key.'_size','Размер в байтах','number',(string)($release['size'] ?? ''),false);
        field($key.'_sha256','SHA-256','text',$release['sha256'] ?? '',false);
        echo '<label>Описание изменений<textarea rows="6" name="',$key,'_changes">',h($release['changes'] ?? ''),'</textarea></label></div>';
    }
    echo '</div></section>';
    submit('Сохранить настройки');
}

function issuedLink(string $title, string $url, string $note): void {
    echo '<section class="panel issued-link"><h2>',icon('link'),h($title),'</h2><p>',h($note),'</p>',
        '<div><input aria-label="Одноразовая ссылка" readonly value="',h($url),'">',
        '<button type="button" class="secondary" hidden>',icon('copy'),'<span>Копировать</span></button></div></section>';
}

function userManagement(PDO $db, array $user, string $mode): void {
    if (isset($_SESSION['new_reset'])) {
        [$name,$token,$until] = $_SESSION['new_reset'];
        unset($_SESSION['new_reset']);
        if ($until > time()) {
            $settings = mailSettings($db);
            $base = isset($settings['base']) ? $settings['base'] . '/' : '';
            issuedLink('Сброс пароля для ' . $name, $base . '?p=reset#' . $token,
                'Проверьте личность пользователя и передайте ссылку лично. Она действует 15 минут с момента выдачи и показывается один раз.');
        }
    }
    if (isset($_SESSION['new_invite'])) {
        issuedLink('Приглашение создано','?invite=' . $_SESSION['new_invite'],
            'Скопируйте ссылку сейчас. Она действует 7 дней и подходит для одной регистрации.');
        unset($_SESSION['new_invite']);
    }
    $pending = sql($db,"SELECT id,name FROM miga_users WHERE state='pending' AND admin=0 ORDER BY id")->fetchAll();
    $modeLabel = ['open'=>'Открытая регистрация', 'moderated'=>'С одобрением администратора', 'invite'=>'По приглашению'];
    echo '<section class="panel requests"><div class="requests-title"><h2>Заявки на регистрацию</h2>',
        '<a href="?p=admin&amp;section=settings">',icon('settings'),h($modeLabel[$mode]),'</a></div>';
    if (!$pending) {
        echo '<div class="requests-empty"><span>',icon('inbox'),'</span><h3>Новых заявок нет</h3>',
            '<small>', $mode === 'moderated' ? 'Здесь появятся заявки, которые нужно одобрить.' : 'Текущий режим регистрации не требует одобрения.', '</small></div>';
    }
    foreach ($pending as $row) {
        echo '<article><strong>',icon('user'),h($row['name']),'</strong>';
        form('review');
        echo '<input type="hidden" name="id" value="',h($row['id']),'"><button name="decision" value="active">',icon('tick'),'Одобрить</button>',
            '<button class="secondary" name="decision" value="rejected">Отклонить</button></form></article>';
    }
    echo '</section><div class="admin-actions"><section class="panel"><h2>',icon('link'),'Приглашение</h2>',
        '<p>Приглашение действует 7 дней. По ссылке можно зарегистрироваться один раз.</p>';
    form('invite');
    echo '<button>',icon('plus'),'Создать приглашение</button></form></section>',
        '<section class="panel"><h2>',icon('key'),'Сброс пароля</h2>',
        '<p>Одноразовая ссылка действует 15 минут. Для администраторов доступен сброс по почте.</p>',
        '<details><summary class="button secondary">',icon('key'),'Выдать ссылку</summary>';
    form('admin-reset');
    field('name','Имя пользователя');
    echo '<small>Новая ссылка заменит предыдущую. Подтвердите действие данными администратора.</small>';
    reauthenticationFields($user);
    submit('Создать ссылку');
    echo '</details></section></div>';
}
