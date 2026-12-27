<?php
declare(strict_types=1);
$source = is_file(__DIR__ . '/src/repository.php') ? __DIR__ . '/src' : __DIR__ . '/../src';
$portalLock = null;
if (is_file($source.'/../config.php')) {
    $portalLock = @fopen($source.'/../config.php','rb');
    if (!$portalLock || !flock($portalLock,LOCK_SH | LOCK_NB)) {
        http_response_code(503);
        header('Retry-After: 5');
        exit;
    }
}
require $source . '/repository.php';

require $source . '/views.php';
require $source . '/account.php';
require $source . '/recovery.php';
require $source . '/recovery-views.php';
require $source . '/admin.php';
require $source . '/portal.php';
$nonce = base64_encode(random_bytes(18));
ini_set('display_errors', '0');
header("Content-Security-Policy: default-src 'self'; script-src 'nonce-$nonce'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'");
securityHeaders();
if (FTP_LAYOUT) session_name('MIGA' . substr(hash('sha256',__DIR__),0,20));
session_start(['gc_maxlifetime'=>IDLE_SECONDS,'use_only_cookies'=>true, 'cookie_httponly' => true, 'cookie_samesite' => 'Lax', 'use_strict_mode' => true,
    'cookie_secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off']);
if (sessionExpired($_SESSION, time())) renewSession(['message'=>'Сеанс завершён. Войдите заново.']);
$_SESSION['csrf'] ??= bin2hex(random_bytes(32));
if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['captcha'])) serveCaptcha($_GET['captcha']);

function h(string|int $s): string {
    return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function field(string $key, string $label, string $type = 'text', string $value = '', bool $required = true, string $autocomplete = ''): void {
    echo '<label>',h($label),'<input name="',h($key),'" type="',h($type),'" value="',h($value),'"',
        $autocomplete !== '' ? ' autocomplete="' . h($autocomplete) . '"' : '', $required ? ' required' : '', '></label>';
}

function form(string $action): void {
    echo '<form method="post"><input type="hidden" name="csrf" value="',h($_SESSION['csrf']),
        '"><input type="hidden" name="action" value="',h($action),'">';
}

function selectBox(string $key, string $label, array $options, string $selected): void {
    echo '<label><span>',h($label),'</span><select name="',h($key),'">';
    foreach ($options as $key => $title) echo '<option value="',h($key),'"', $selected === $key ? ' selected' : '', '>',h($title),'</option>';
    echo '</select></label>';
}

function submit(string $title): void {
    echo '<button>',h($title),'</button></form>';
}

function param(string $key): string {
    $value = $_POST[$key] ?? '';
    ensure(is_string($value));
    return $value;
}

function go(string $page, string $message = '', string $section = ''): never {
    $_SESSION['message'] = $message;
    header('Location: ?p=' . rawurlencode($page) . ($section === '' ? '' : '&section=' . rawurlencode($section)), true, 303);
    exit;
}

function credentials(bool $repeat, string $initialName = ''): void {
    $name = is_string($_POST['name'] ?? null) ? $_POST['name'] : $initialName;
    field('name', 'Имя пользователя', 'text', $name, autocomplete:'username');
    field('password', $repeat ? 'Пароль от 12 до 72 байт' : 'Пароль', 'password',
        autocomplete:$repeat ? 'new-password' : 'current-password');
    if ($repeat) field('repeat', 'Повторите пароль', 'password', autocomplete:'new-password');
}

function accountPassword(): string {
    ensure(param('password') === param('repeat'), 'Пароли не совпадают');
    return param('password');
}

function migrationFields(): void {
    echo '<details class="migration"><summary>Отдельный пользователь для установки и обновлений</summary>',
        '<p>Оставьте поля пустыми, если основной пользователь может создавать таблицы.</p>';
    field('migration_user', 'Пользователь MySQL', 'text', '', false, 'off');
    field('migration_password', 'Пароль MySQL', 'password', '', false, 'off');
    echo '</details>';
}

function migrationAccount(array $config): array {
    $user = trim(param('migration_user'));
    if ($user !== '') {
        $config['user'] = $user;
        $config['password'] = param('migration_password');
    } else ensure(param('migration_password') === '', 'Укажите имя пользователя для установки.');
    return $config;
}

function setup(string $action): void {
    ensure(extension_loaded('pdo_mysql'), 'Включите расширение PHP PDO MySQL в панели хостинга.');
    ensure(is_writable(dirname(CONFIG)), 'Разрешите PHP запись в папку сайта на время установки.');
    if ($action === 'check') {
        $config = ['host'=>trim(param('host')), 'port'=>(int)param('port'), 'database'=>trim(param('database')),
            'user'=>trim(param('user')), 'password'=>param('dbpassword'), 'prefix'=>tablePrefix(param('prefix'))];
        try { checkFreeTables(connectDb($config)); }
        catch (PDOException) { throw new InvalidArgumentException('Не удалось подключиться к MySQL. Проверьте сервер, базу и данные пользователя.'); }
        renewSession(['setup'=>['config'=>$config, 'until'=>time()+900]]);
        go('admin-account');
    }
    if ($action === 'install') {
        ensure(($_SESSION['setup']['until'] ?? 0) > time(), 'Заново проверьте подключение');
        $config = $_SESSION['setup']['config'];
        $admin = trim(param('name'));
        try { install($config, migrationAccount($config), $admin, accountPassword(), param('mode')); }
        catch (PDOException) { throw new InvalidArgumentException('Проверьте права MySQL на создание таблиц и внешних ключей и доступ рабочего пользователя.'); }
        renewSession(['first_login'=>$admin]);
        go('login', 'Репозиторий установлен. Введите пароль администратора, заданный на втором шаге.');
    }
    echo '<h1>Установка M.I.G.A.</h1>';
    if (($_GET['p'] ?? '') === 'admin-account' && ($_SESSION['setup']['until'] ?? 0) > time()) {
        $config = $_SESSION['setup']['config'];
        echo '<p>Шаг 2 из 2 · Администратор</p><small>База ',h($config['database']),' · Префикс ',h($config['prefix']),'</small>';
        form('install');
        credentials(true);
        selectBox('mode', 'Регистрация', MODES, 'moderated');
        migrationFields();
        echo '<a href="?">Изменить подключение</a>';
        submit('Установить');
        return;
    }
    echo '<p>Шаг 1 из 2 · Подключение к MySQL</p>';
    form('check');
    field('host', 'Сервер', 'text', 'localhost');
    field('port', 'Порт', 'number', '3306');
    field('database', 'База данных');
    field('user', 'Пользователь MySQL', autocomplete:'off');
    field('dbpassword', 'Пароль MySQL', 'password', autocomplete:'off');
    field('prefix','Префикс таблиц','text','miga_');
    echo '<small>Для каждого сайта в одной базе выберите свой префикс. Например, miga_ и forum_.</small>';
    submit('Проверить подключение');
}

function handle(PDO $db, string $action, ?array $user, int $version): void {
    if ($action === '') return;
    if ($version === SCHEMA || ($version >= 4 && $version < SCHEMA && in_array($action, ['login','verify'], true)))
        handleAccount($db, $action, $user, $version);
    if ($action === 'login' && $version < 4) {
        $row = sql($db, "SELECT id,password_hash FROM miga_users WHERE name=? AND admin=1 AND state='active'", [trim(param('name'))])->fetch();
        ensure($row && password_verify(param('password'), $row['password_hash']), 'Требуется вход администратора');
        renewSession(['upgrade_user'=>$row['id'],'upgrade_until'=>time()+300]);
        go('upgrade');
    }
    if ($action === 'logout') {
        if ($version === SCHEMA && $user) recordEvent($db, 'logout', (int)$user['id']);
        renewSession();
        go('catalog');
    }
    if ($action === 'portal-update') {
        global $portalLock;
        ensure(!empty($user['admin']) && $version === SCHEMA && is_resource($portalLock));
        $migrator = param('migration_user') === '' ? $db : connectDb(migrationAccount(require CONFIG));
        $installed = portalInstall(dirname(CONFIG),FTP_LAYOUT,param('release'),$portalLock,db:$migrator);
        go('upgrade','Портал обновлён до версии '.$installed.'.');
    }
    if ($action === 'upgrade') {
        ensure(!empty($user['admin']) && param('backup') === 'yes' && $version < SCHEMA);
        $migrator = connectDb(migrationAccount(require CONFIG));
        global $portalLock;
        ensure(is_resource($portalLock) && flock($portalLock,LOCK_EX | LOCK_NB),'Портал занят. Повторите попытку.');
        migrate($migrator, schema($migrator));
        recordEvent($migrator, 'upgrade', (int)$user['id']);
        renewSession();
        go('login', 'База обновлена до версии ' . SCHEMA . '. Войдите заново.');
    }
    ensure($version === SCHEMA);
    handleRecovery($db, $action, $user);
    if ($action === 'register') {
        if (captchaOptions($db)['registration']) checkCaptcha('register');
        throttle($db, 'register', origin(), 5, 3600);
        $settings = mailSettings($db);
        $name = trim(param('name'));
        $email = !empty($settings['enabled']) || trim(param('email')) !== '' ? emailAddress(param('email')) : '';
        if (!empty($settings['enabled'])) throttle($db,'email-destination',strtolower($email),5,900);
        $state = registerUser($db, $name, accountPassword(), $_SESSION['invite'] ?? '', $email);
        unset($_SESSION['invite']);
        $message = $state === 'active' ? 'Теперь можно войти.' : 'Заявка отправлена администратору.';
        if (!empty($settings['enabled'])) {
            $id = (int)sql($db,'SELECT id FROM miga_users WHERE name=?',[$name])->fetchColumn();
            $token = makeAccountLink($db,$id,'confirm',$email);
            $message .= sendAccountLink($db,$settings,$id,$email,$name,'confirm',$token)
                ? ' Проверьте почту, чтобы подтвердить адрес для восстановления доступа.'
                : ' Отправить письмо не удалось. После входа запросите новое в разделе «Безопасность».';
        }
        go('login', $message);
    }
    ensure($user !== null, 'Войдите в учётную запись');
    if ($action === 'publish') {
        throttle($db, 'publish', (string)$user['id'], 30, 3600);
        publish($db, (int)$user['id'], trim(param('name')), param('platform'), $_POST, (int)param('id'), (int)param('version'));
        recordEvent($db, 'publish', (int)$user['id'], (int)param('id') ?: (int)$db->lastInsertId());
        go('catalog', 'Список опубликован');
    }
    ensure(!empty($user['admin']), 'Нет прав администратора');
    if ($action === 'github_release') {
        header('Content-Type: application/json; charset=utf-8');
        try {
            throttle($db,'github-release',(string)$user['id'],30,60);
            echo json_encode(['files'=>githubRelease(param('link'),param('platform'))],JSON_THROW_ON_ERROR);
        } catch (Throwable $e) {
            http_response_code(400);
            echo json_encode(['error'=>$e instanceof InvalidArgumentException ? $e->getMessage() : 'Не удалось получить данные релиза.']);
        }
        exit;
    }
    if ($action === 'settings') {
        ensure(param('release_settings') === '1', 'Обновите страницу настроек.');
        $metadata = [];
        ensure(isset(MODES[param('mode')]));
        foreach (array_keys(CLIENTS) as $platform) {
            $url = param($platform);
            ensure($url === '' || (strlen($url) <= 1024 && filter_var($url, FILTER_VALIDATE_URL) &&
                parse_url($url, PHP_URL_SCHEME) === 'https' && parse_url($url, PHP_URL_USER) === null), 'Нужна HTTPS-ссылка');
            $item = releaseMetadata($url,trim(param($platform.'_version')),trim(param($platform.'_size')),
                trim(param($platform.'_sha256')),trim(param($platform.'_changes')));
            ensure($platform !== 'windows' || $item === null || windowsSetupUrl($url), 'Для обновления Windows укажите ссылку на MIGA-Setup.exe.');
            $metadata[] = $item === null ? null : json_encode($item,JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
        }
        ensure(param('captcha_settings') === '1', 'Обновите страницу настроек.');
        $db->beginTransaction();
        try {
            sql($db, 'UPDATE miga_settings SET registration=?,windows_url=?,android_url=?,windows_release=?,android_release=? WHERE id=1',
                [param('mode'),param('windows'),param('android'),...$metadata]);
            sql($db, 'UPDATE miga_captcha SET registration=?,login=? WHERE id=1',
                [(int)(param('captcha_registration') === '1'),(int)(param('captcha_login') === '1')]);
            recordEvent($db, 'settings', (int)$user['id']);
            $db->commit();
        } catch (Throwable $e) {
            if ($db->inTransaction()) $db->rollBack();
            throw $e;
        }
        go('admin', 'Настройки сохранены', 'settings');
    }
    if ($action === 'invite') {
        throttle($db, 'invite', (string)$user['id'], 30, 3600);
        $token = bin2hex(random_bytes(32));
        sql($db, 'INSERT INTO miga_invites(digest,expires) VALUES(?,DATE_ADD(UTC_TIMESTAMP(), INTERVAL 7 DAY))', [hash('sha256', $token)]);
        recordEvent($db, 'invite', (int)$user['id']);
        $_SESSION['new_invite'] = $token;
        go('admin');
    }
    if ($action === 'review') {
        ensure(in_array(param('decision'), ['active','rejected'], true));
        $review = sql($db, "UPDATE miga_users SET state=? WHERE id=? AND state='pending' AND admin=0", [param('decision'),(int)param('id')]);
        ensure($review->rowCount() === 1, 'Заявка уже обработана или не найдена');
        recordEvent($db, 'review.' . param('decision'), (int)$user['id'], (int)param('id'));
        go('admin', 'Решение сохранено');
    }
    throw new InvalidArgumentException('Неизвестное действие');
}

function page(PDO $db, string $page, ?array $user, int $version): void {
    if ($page === 'verify' && $version >= 4 && $version <= SCHEMA) { verificationPage($db, $version); return; }
    if ($version !== SCHEMA) $page = !empty($user['admin']) ? 'upgrade' : 'login';
    if (in_array($page,['forgot','reset','confirm'],true)) { recoveryPage($db,$page); return; }
    if ($page === 'security') { securityPage($db, $user); return; }
    if ($page === 'audit') { auditPage($db, $user); return; }
    $publishAfterLogin = $page === 'publish' && !$user;
    if ($publishAfterLogin) $page = 'login';
    if ($page === 'login') {
        echo '<h1>Войти</h1>';
        if ($version !== SCHEMA) echo '<p>Для обновления базы войдите как администратор.</p>';
        if ($publishAfterLogin) echo '<p>Войдите, чтобы опубликовать список правил.</p>';
        form('login');
        if ($publishAfterLogin) echo '<input type="hidden" name="next" value="publish">';
        credentials(false, $_SESSION['first_login'] ?? '');
        unset($_SESSION['first_login']);
        if ($version >= 5 && $version <= SCHEMA && captchaOptions($db)['login'] && loginCaptchaRequired($db)) captchaField('login');
        submit('Войти');
        if ($version === SCHEMA) echo '<div class="auth-links"><a href="?p=forgot">Забыли пароль?</a><a href="?p=register">Зарегистрироваться</a></div>';
        return;
    }
    if ($page === 'upgrade') {
        ensure(!empty($user['admin']));
        echo '<h1>Обновление репозитория</h1>';
        if ($version === SCHEMA) { portalPage(); return; }
        ensure($version < SCHEMA, 'Загрузите новую версию приложения');
        echo '<p>Шаг 1 из 2 · Версия базы ', $version, ' → ', SCHEMA, '</p>';
        form('upgrade');
        migrationFields();
        echo '<label><input type="checkbox" name="backup" value="yes" required> Резервная копия базы создана</label>';
        submit('Обновить');
        return;
    }
    $options = sql($db, 'SELECT * FROM miga_settings WHERE id=1')->fetch();
    if ($page === 'register') {
        echo '<h1>Регистрация</h1><p>',h(MODES[$options['registration']]),'</p>';
        ensure($options['registration'] !== 'invite' || isset($_SESSION['invite']), 'Откройте ссылку-приглашение');
        form('register');
        credentials(true);
        $mailEnabled = !empty(mailSettings($db)['enabled']);
        field('email', $mailEnabled ? 'Электронная почта' : 'Электронная почта (необязательно)', 'email',
            is_string($_POST['email'] ?? null) ? $_POST['email'] : '', $mailEnabled);
        if ($mailEnabled) echo '<small>Отправим ссылку для подтверждения адреса. Почта нужна для восстановления пароля.</small>';
        if (captchaOptions($db)['registration']) captchaField('register');
        submit('Зарегистрироваться');
    } elseif ($page === 'download') {
        echo '<h1>Скачать MIGA</h1>';
        echo '<div class="downloads">';
        foreach (CLIENTS as $key => $label) {
            $release = publishedUpdate($options,$key);
            $url = $options[$key.'_url'];
            if (preg_match('~^https://localhost(?::[0-9]+)?(/downloads/[a-z0-9_.-]+\.(?:exe|apk))$~iD', $url, $match))
                $url = $match[1];
            echo '<article class="panel"><span class="file ',$key,'">',icon($key),'</span><h2>',h($label),'</h2>',
                $release ? '<p>Версия '.h($release['version']).' · '.round($release['size']/1048576,1).' МБ</p>' : '',
                !empty($release['changes']) ? '<details><summary>Что нового</summary><p>'.nl2br(h($release['changes'])).'</p></details>' : '',
                $url ? '<a class="button" href="'.h($url).'">'.icon('download').'Скачать</a>' : '<small>Ссылка пока не задана</small>','</article>';
        }
        echo '</div>';
    } elseif ($page === 'admin') {
        ensure(!empty($user['admin']), 'Нет доступа');
        adminPage($db,$user,$options);
    } elseif ($page === 'publish') {
        $id = (int)($_GET['id'] ?? 0);
        $row = $id ? sql($db, 'SELECT * FROM miga_lists WHERE id=? AND author_id=?',[$id,$user['id']])->fetch() : [];
        ensure($row !== false, 'Нет доступа к публикации');
        $values = $id ? json_decode($row['rules'], true, 8, JSON_THROW_ON_ERROR) : [];
        echo '<h1>', $id ? 'Новая версия списка' : 'Опубликовать список', '</h1>';
        echo '<div class="layout editor"><section class="panel">';
        form('publish');
        echo '<input type="hidden" name="id" value="',$id,'"><input type="hidden" name="version" value="',(int)($row['version'] ?? 0),'">';
        field('name','Название','text',$row['name'] ?? '');
        selectBox('platform','Платформа', $id ? [$row['platform'] => PLATFORMS[$row['platform']]] : PLATFORMS, $row['platform'] ?? 'windows');
        echo '<small>Универсальный список подходит для Windows и Android. В него можно добавить домены и публичные IPv4. Укажите по одному правилу в строке.</small>';
        echo '<label class="apps">Имена файлов процессов Windows (например, .exe или .pae) или пакеты Android<textarea rows="4" name="apps" aria-describedby="children-hint" placeholder=" ">',h(implode("\n",applicationLines($values))),'</textarea></label>';
        echo '<small id="children-hint">Чтобы дочерние процессы использовали тот же маршрут, добавьте <code>/children</code> через пробел после имени программы. Без этой пометки правило действует только для самой программы.<br>Например, <code>launcher.exe /children</code></small>';
        foreach (['domains'=>'Доменные маски','ips'=>'IPv4, CIDR или диапазоны'] as $key=>$label)
            echo '<label>',h($label),'<textarea rows="4" name="',$key,'">',h(implode("\n",$values[$key] ?? [])),'</textarea></label>';
        submit('Опубликовать');
        echo '</section><aside class="panel"><h2>Мои публикации</h2>';
        if ($id) echo '<a class="more" href="?p=publish">',icon('plus'),'Новый список</a>';
        $mine = sql($db,'SELECT l.id,l.name,l.version,l.platform,
            (SELECT COUNT(*) FROM miga_imports i WHERE i.list_id=l.id) AS downloads
            FROM miga_lists l WHERE l.author_id=? ORDER BY l.id DESC',[$user['id']])->fetchAll();
        if (!$mine) echo '<p>Здесь появятся ваши списки. Выберите список, чтобы опубликовать новую версию.</p>';
        foreach ($mine as $item) {
            echo '<a class="mine" href="?p=publish&amp;id=',h($item['id']),'"><b>',h($item['name']),'</b>',
                '<small>',h(PLATFORMS[$item['platform']]),' · v',h($item['version']),' · Скачиваний ',h($item['downloads']),'</small>',icon('arrow'),'</a>';
        }
        echo '</aside></div>';
    } else showCatalog($db, $user);
}

$user = null;
$current = 'setup';
ob_start();
try {
    $action = '';
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        ensure(hash_equals($_SESSION['csrf'], param('csrf')), 'Обновите страницу');
        $action = param('action');
    }
    if (!is_file(CONFIG)) setup($action);
    else {
        if (isset($_GET['invite']) && preg_match('/^[a-f0-9]{64}$/D', $_GET['invite'])) {
            $_SESSION['invite'] = $_GET['invite'];
            go('register');
        }
        $db = connectDb(require CONFIG);
        $version = schema($db);
        if ($version >= 4 && $version <= SCHEMA) $user = signedInUser($db);
        elseif (($_SESSION['upgrade_until'] ?? 0) > time())
            $user = sql($db, "SELECT id,name,admin FROM miga_users WHERE id=? AND admin=1 AND state='active'",
                [$_SESSION['upgrade_user']])->fetch() ?: null;
        $current = $_GET['p'] ?? 'catalog';
        try {
            handle($db, $action, $user, $version);
        } catch (InvalidArgumentException $e) {
            if ($version !== SCHEMA || !in_array($action, ['login','verify','register','forgot','reset','confirm'], true)) throw $e;
            http_response_code(400);
            $current = $action === 'login' && ($_POST['next'] ?? '') === 'publish' && !$user ? 'publish' : $action;
            echo '<p role="alert" class="form-error">',h($e->getMessage()),'</p>';
        }
        page($db, $current, $user, $version);
    }
} catch (Throwable $e) {
    $current = 'error';
    ob_clean();
    if ($e instanceof Throttled) header('Retry-After: ' . $e->retry);
    http_response_code($e instanceof Throttled ? 429 : ($e instanceof InvalidArgumentException ? 400 : 500));
    $back = match ($action) {
        'login','register','verify'=>'?p=' . $action,
        'install'=>'?p=admin-account',
        'begin','enable','disable','replace','change-password','bind-email'=>'?p=security',
        'smtp-save','smtp-test'=>'?p=admin&section=smtp',
        'settings'=>'?p=admin&section=settings',
        'admin-reset','invite','review'=>'?p=admin',
        'forgot','reset','confirm'=>'?p=forgot',
        'publish'=>'?p=publish',
        'upgrade','portal-update'=>'?p=upgrade',
        default=>'?'
    };
    echo '<h1>Действие не выполнено</h1><p>',h($e instanceof InvalidArgumentException || $e instanceof Throttled ? $e->getMessage() :
        ($e->getCode() === '23000' ? 'Такое имя уже занято' : 'Проверьте подключение к базе данных и параметры запроса')),
        '</p><a href="',h($back),'">Вернуться</a>';
}
$content = ob_get_clean();
?>
<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title><?=h(match ($current) {
    'publish'=>'Публикации', 'admin'=>'Управление', 'download'=>'Скачать MIGA', 'login'=>'Вход',
    'security'=>'Безопасность', 'verify'=>'Подтверждение входа', 'audit'=>'Журнал безопасности',
    'forgot'=>'Восстановление пароля', 'reset'=>'Новый пароль', 'confirm'=>'Подтверждение почты',
    'register'=>'Регистрация', 'upgrade'=>'Обновление', 'setup'=>'Установка', default=>'Каталог правил'
})?> · M.I.G.A.</title>
<link rel="icon" type="image/x-icon" href="favicon.ico?v=2">
<link rel="stylesheet" href="style.css?v=11">
</head>
<body>
<?php navigation($current, $user); ?>
<main class="wrap<?=in_array($current, ['login','register','setup','upgrade','error','verify','security','forgot','reset','confirm'],true) || ($current === 'publish' && !$user) ? ' compact' : ''?>">
<?php if (!empty($_SESSION['message'])): ?>
    <div class="notice" role="status"><?=icon('tick')?><?=h($_SESSION['message'])?><button class="plain" type="button" aria-label="Закрыть"><?=icon('close')?></button></div>
<?php endif;
unset($_SESSION['message']);
echo $content; ?>
</main>
<script nonce="<?=h($nonce)?>">
document.querySelector('.notice button')?.addEventListener('click', event => event.currentTarget.closest('.notice').remove())
for (const button of document.querySelectorAll('[data-release]')) {
    button.addEventListener('click', async () => {
        const platform = button.dataset.release
        const link = prompt('Ссылка на релиз GitHub', 'https://github.com/exzod-ik/miga/releases/tag/')
        if (!link) return
        const fields = button.form.elements
        button.disabled = true
        button.textContent = 'Получаем данные…'
        try {
            const response = await fetch(location.pathname, {
                method: 'POST',
                body: new URLSearchParams({action: 'github_release', platform, link, csrf: fields.csrf.value})
            })
            const data = await response.json()
            if (data.error) return alert(data.error)
            const files = data.files
            let file = files[0]
            if (files.length > 1) {
                const number = prompt('Укажите номер файла\n' + files.map((item,i) => (i+1) + '. ' + item.name).join('\n'))
                if (!number) return
                file = files[Number(number)-1]
                if (!file) return alert('Некорректный номер файла')
            }
            fields[platform].value = file.url
            for (const key of ['version','size','sha256','changes']) fields[platform+'_'+key].value = file[key]
            if (!file.sha256) alert('GitHub не вернул SHA-256. Заполните поле вручную.')
        } catch { alert('Не удалось получить релиз. Проверьте подключение и сеанс администратора.') }
        finally {
            button.disabled = false
            button.textContent = 'Заполнить из GitHub'
        }
    })
}
const linkToken = document.querySelector('input[name=token]')
if (linkToken && /^#[a-f0-9]{64}$/.test(location.hash)) {
    linkToken.value = location.hash.slice(1)
    history.replaceState(null, '', location.pathname + location.search)
}
for (const box of document.querySelectorAll('.issued-link')) {
    const input = box.querySelector('input')
    const button = box.querySelector('button')
    const label = button.querySelector('span')
    input.value = new URL(input.value, location.href).href
    input.addEventListener('click', () => input.select())
    button.hidden = false
    button.addEventListener('click', async () => {
        input.select()
        try {
            await navigator.clipboard.writeText(input.value)
            label.textContent = 'Скопировано'
        } catch {
            label.textContent = 'Скопируйте выделенную ссылку'
        }
    })
}
for (const box of document.querySelectorAll('.captcha')) {
    const button = box.querySelector('button')
    const image = box.querySelector('img')
    const field = box.querySelector('[name=captcha]')
    button.hidden = false
    image.onload = image.onerror = () => { button.disabled = false }
    button.addEventListener('click', () => {
        button.disabled = true
        const url = new URL(image.src)
        url.searchParams.set('v', Date.now())
        image.src = url
        field.value = ''
        field.focus()
    })
}
const source = document.querySelector('.source')
if (source) {
    const address = source.querySelector('input')
    const status = source.nextElementSibling
    address.value = new URL('.', location.href).href.replace(/\/$/, '')
    source.hidden = false
    address.addEventListener('click', () => address.select())
    source.querySelector('button').addEventListener('click', async () => {
        try {
            await navigator.clipboard.writeText(address.value)
            status.textContent = 'Адрес скопирован'
        } catch {
            address.select()
            status.textContent = 'Скопируйте выделенный адрес'
        }
    })
}
</script>
</body>
</html>
