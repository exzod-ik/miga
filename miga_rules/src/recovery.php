<?php
declare(strict_types=1);

require_once __DIR__ . '/mail.php';

const BAD_LINK = 'Ссылка недействительна или истекла. Запросите новую.';

function authorizeAccountChange(PDO $db, array $user): void {
    $id = (int)$user['id'];
    $row = checkPassword($db, $user['name'], param('password'), $id);
    ensure(hash_equals($user['epoch'], $row['epoch']), 'Войдите заново.');
    if ($row['otp']) factorAction($db, 'verify', $id, $row['epoch'], trim(param('code')));
}

function accountContact(PDO $db, int $id): array {
    return sql($db, 'SELECT email,pending FROM miga_contacts WHERE user_id=?', [$id])->fetch() ?: [];
}

function makeAccountLink(PDO $db, int $id, string $purpose, ?string $address = null, ?int $admin = null, ?string $epoch = null): string {
    $token = bin2hex(random_bytes(32));
    $digest = hash('sha256', $token, true);
    $until = time()+900;
    $db->beginTransaction();
    try {
        $user = sql($db, 'SELECT state,admin FROM miga_users WHERE id=? FOR UPDATE', [$id])->fetch();
        ensure($user && ($user['state'] === 'active' || ($purpose === 'confirm' && $user['state'] === 'pending')));
        if ($epoch !== null) {
            $current = sql($db,'SELECT epoch FROM miga_security WHERE user_id=? FOR UPDATE',[$id])->fetchColumn();
            ensure(hash_equals($epoch, (string)$current), 'Войдите заново.');
        }
        if ($purpose === 'confirm') {
            ensure($address !== null);
            sql($db, 'INSERT INTO miga_contacts(user_id,pending,confirm_hash,confirm_until) VALUES(?,?,?,?)
                ON DUPLICATE KEY UPDATE pending=?,confirm_hash=?,confirm_until=?',
                [$id,$address,$digest,$until,$address,$digest,$until]);
        } else {
            ensure($purpose === 'reset');
            if ($admin !== null) {
                ensure(!$user['admin'], 'Для администратора используйте восстановление по почте.');
                sql($db,'INSERT INTO miga_contacts(user_id,reset_hash,reset_until) VALUES(?,?,?)
                    ON DUPLICATE KEY UPDATE reset_hash=?,reset_until=?',[$id,$digest,$until,$digest,$until]);
            } else {
                ensure($address !== null && sql($db,'UPDATE miga_contacts SET reset_hash=?,reset_until=?
                    WHERE user_id=? AND email=?',[$digest,$until,$id,$address])->rowCount() === 1);
            }
            recordEvent($db, $admin === null ? 'reset.request' : 'reset.admin', $admin, $id);
        }
        $db->commit();
        return $token;
    } catch (Throwable $e) {
        if ($db->inTransaction()) $db->rollBack();
        throw $e;
    }
}

function finishAccountChange(PDO $db, string $action, string $token, string $password = '', ?array $actor = null): void {
    $change = $action === 'change-password';
    $confirm = $action === 'confirm';
    ensure($change || $confirm || $action === 'reset');
    if ($change) {
        ensure($actor !== null);
        $id = (int)$actor['id'];
    } else {
        ensure(preg_match('/^[0-9a-f]{64}$/D', $token) === 1, BAD_LINK);
        $field = $confirm ? 'confirm_hash' : 'reset_hash';
        $digest = hash('sha256', $token, true);
        $id = (int)sql($db, "SELECT user_id FROM miga_contacts WHERE $field=?", [$digest])->fetchColumn();
        ensure($id > 0, BAD_LINK);
    }
    $db->beginTransaction();
    try {
        $user = sql($db,'SELECT name,state,password_hash FROM miga_users WHERE id=? FOR UPDATE',[$id])->fetch();
        ensure($user && ($user['state'] === 'active' || ($confirm && $user['state'] === 'pending')), BAD_LINK);
        if ($change) {
            $current = sql($db,'SELECT epoch FROM miga_security WHERE user_id=? FOR UPDATE',[$id])->fetchColumn();
            ensure(hash_equals($actor['epoch'], (string)$current), 'Войдите заново.');
        } else {
            $row = sql($db,'SELECT * FROM miga_contacts WHERE user_id=? FOR UPDATE',[$id])->fetch();
            ensure($row && ($row[$action.'_until'] ?? 0) > time() && hash_equals($row[$field] ?? '', $digest), BAD_LINK);
        }
        if ($confirm) {
            ensure($row['pending'] !== null, BAD_LINK);
            sql($db,'UPDATE miga_contacts SET email=pending,pending=NULL,confirm_hash=NULL,confirm_until=NULL,
                reset_hash=NULL,reset_until=NULL WHERE user_id=?',[$id]);
            recordEvent($db, 'email.confirm', $id);
        } else {
            checkAccount($user['name'], $password);
            ensure(!str_contains($password, "\0"), 'Недопустимый символ в пароле.');
            ensure(!password_verify($password, $user['password_hash']), 'Новый пароль должен отличаться от текущего.');
            sql($db, 'UPDATE miga_users SET password_hash=? WHERE id=?',[password_hash($password,PASSWORD_DEFAULT),$id]);
            $epoch = bin2hex(random_bytes(16));
            sql($db,"INSERT INTO miga_security(user_id,epoch,recovery) VALUES(?,?,'[]')
                ON DUPLICATE KEY UPDATE epoch=?",[$id,$epoch,$epoch]);
            sql($db,'UPDATE miga_contacts SET reset_hash=NULL,reset_until=NULL,confirm_hash=NULL,confirm_until=NULL,
                pending=NULL WHERE user_id=?',[$id]);
            resetAttempts($db,'password',$id);
            recordEvent($db, $change ? 'password.change' : 'password.reset', $id);
        }
        $db->commit();
    } catch (Throwable $e) {
        if ($db->inTransaction()) $db->rollBack();
        if ($confirm && $e->getCode() === '23000') throw new InvalidArgumentException('Этот адрес уже привязан к другой учётной записи.');
        throw $e;
    }
}

function requestPasswordLink(PDO $db, string $email): never {
    $settings = mailSettings($db);
    ensure(!empty($settings['enabled']), 'Отправка почты отключена. Обратитесь к администратору.');
    throttle($db,'reset-ip',origin(),8,900);
    throttle($db,'reset-email',strtolower($email),3,900);
    register_shutdown_function(static function () use ($db,$settings,$email) {
        session_write_close();
        if (function_exists('fastcgi_finish_request')) fastcgi_finish_request();
        try {
            $row = sql($db,"SELECT u.id,u.name,c.email FROM miga_users u JOIN miga_contacts c ON u.id=c.user_id
                WHERE c.email=? AND u.state='active'",[$email])->fetch();
            if (!$row) return;
            $id = (int)$row['id'];
            $token = makeAccountLink($db,$id,'reset',$row['email']);
            sendAccountLink($db,$settings,$id,$row['email'],$row['name'],'reset',$token);
        } catch (Throwable) {
            error_log('MIGA account mail failed');
        }
    });
    go('login', 'Если адрес подтверждён и учётная запись активна, письмо со ссылкой придёт на почту. Ссылка действует 15 минут.');
}

function handleRecovery(PDO $db, string $action, ?array $user): void {
    if ($action === 'forgot') {
        checkCaptcha('forgot');
        requestPasswordLink($db,emailAddress(param('email')));
    }
    if (in_array($action, ['reset','confirm','change-password'], true)) {
        if ($action === 'change-password') {
            ensure($user !== null, 'Войдите заново.');
            authorizeAccountChange($db,$user);
        } else {
            throttle($db,'account-link',origin(),30,900);
        }
        if ($action !== 'confirm') ensure(param('new_password') === param('repeat'), 'Пароли не совпадают.');
        finishAccountChange($db,$action,param('token'),param('new_password'),$user);
        if ($action === 'confirm') go($user ? 'security' : 'login', 'Адрес электронной почты подтверждён.');
        renewSession();
        go('login', 'Пароль изменён. Все сеансы завершены. Войдите с новым паролем.');
    }
    if (!in_array($action,['bind-email','admin-reset','smtp-save','smtp-test'],true)) return;
    ensure($user !== null && ($action === 'bind-email' || $user['admin']), 'Нет доступа.');
    $id = (int)$user['id'];
    $settings = mailSettings($db);
    if ($action === 'bind-email') {
        ensure(!empty($settings['enabled']), 'Отправка почты отключена.');
        $email = emailAddress(param('email'));
        authorizeAccountChange($db,$user);
        throttle($db,'bind-email',(string)$id,4,900);
        throttle($db,'email-destination',strtolower($email),5,900);
        $token = makeAccountLink($db,$id,'confirm',$email,null,$user['epoch']);
        ensure(sendAccountLink($db,$settings,$id,$email,$user['name'],'confirm',$token),
            'Не удалось отправить письмо. Попробуйте позже или обратитесь к администратору.');
        go('security','Проверьте почту. Для привязки адреса откройте ссылку в течение 15 минут.');
    }
    if ($action === 'admin-reset') {
        authorizeAccountChange($db,$user);
        throttle($db,'admin-reset',(string)$id,10,900);
        $target = sql($db,"SELECT id,name FROM miga_users WHERE name=? AND state='active' AND admin=0",
            [trim(param('name'))])->fetch();
        ensure((bool)$target, 'Укажите имя активного пользователя без прав администратора.');
        $token = makeAccountLink($db,(int)$target['id'],'reset',null,$id);
        $_SESSION['new_reset'] = [$target['name'],$token,time()+900];
        go('admin');
    }
    if ($action === 'smtp-test') {
        ensure(isset($settings['host']), 'Сначала сохраните параметры SMTP.');
        throttle($db,'smtp-test',(string)$id,5,900);
        sendMailMessage($settings,emailAddress(param('recipient')),'M.I.G.A. · Проверка SMTP','Почта портала настроена.');
        recordEvent($db,'smtp.test',$id);
        go('admin','Сервер SMTP принял тестовое письмо.','smtp');
    }
    $fields = ['enabled'=>param('enabled') === '1'];
    foreach (['host','port','mode','base','sender','login'] as $key) $fields[$key] = param($key);
    authorizeAccountChange($db,$user);
    $settings = smtpConfiguration($settings,$fields,param('smtp_password'));
    sql($db,'UPDATE miga_smtp SET settings=? WHERE id=1',[json_encode($settings,JSON_THROW_ON_ERROR)]);
    recordEvent($db,'smtp.save',$id);
    go('admin','Настройки SMTP сохранены.','smtp');
}
