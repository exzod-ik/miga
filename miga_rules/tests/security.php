<?php
declare(strict_types=1);
require __DIR__ . '/../src/repository.php';

require_once __DIR__ . '/../src/captcha.php';
require_once __DIR__ . '/../src/recovery.php';

function check(bool $ok): void {
    if (!$ok) throw new RuntimeException('Security check failed at ' . debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 1)[0]['line']);
}

function rejected(callable $test, string $type = InvalidArgumentException::class): void {
    try { $test(); }
    catch (Throwable $e) { if ($e instanceof $type) return; throw $e; }
    throw new RuntimeException('Expected rejection');
}

function testCaptcha(PDO $db): void {
    $options = captchaOptions($db);
    check($options['registration'] && $options['login']);
    sql($db, 'UPDATE miga_captcha SET registration=0 WHERE id=1');
    migrate($db, 4);
    check(!captchaOptions($db)['registration'] && captchaOptions($db)['login']);
    sql($db, 'UPDATE miga_captcha SET registration=1 WHERE id=1');
    for ($i = 0; $i < 3; $i++) {
        check(!loginCaptchaRequired($db));
        loginFailed($db);
    }
    check(loginCaptchaRequired($db));
    sql($db,'UPDATE miga_limits SET expires=0 WHERE bucket=?',[bucketKey('captcha-login',origin())]);
    check(!loginCaptchaRequired($db));
    for ($i = 0; $i < 3; $i++) loginFailed($db);
    check(loginCaptchaRequired($db));
    clearLoginFailures($db);
    check(!loginCaptchaRequired($db));
    $id = newCaptcha('register');
    $code = issueCaptcha($id);
    $png = captchaPng($code);
    check(str_starts_with($png, "\x89PNG\r\n\x1a\n") && strlen($code) === 6);
    consumeCaptcha('register',$id,strtolower($code));
    rejected(fn()=>consumeCaptcha('register',$id,$code));
    $id = newCaptcha('login');
    $code = issueCaptcha($id);
    rejected(fn()=>consumeCaptcha('register',$id,$code));
    $id = newCaptcha('login');
    $code = issueCaptcha($id);
    $_SESSION['captchas'][$id]['until'] = time();
    rejected(fn()=>consumeCaptcha('login',$id,$code));
    $id = newCaptcha('verify');
    $code = issueCaptcha($id);
    do { $new = issueCaptcha($id); } while ($new === $code);
    rejected(fn()=>consumeCaptcha('verify',$id,$code));
    rejected(fn()=>consumeCaptcha('verify',$id,$new));
    rejected(fn()=>consumeCaptcha('login','',''));
}

function testRecovery(PDO $db): void {
    $name = 'RecoveryUser';
    $address = emailAddress('recovery@example.org');
    $password = bin2hex(random_bytes(16));
    $next = bin2hex(random_bytes(16));
    rejected(fn()=>emailAddress("user@example.org\r\nBcc:test@example.org"));
    sql($db,"INSERT INTO miga_users(name,password_hash,state) VALUES(?,?,'active')",[$name,password_hash($password,PASSWORD_DEFAULT)]);
    $id = (int)$db->lastInsertId();
    $token = makeAccountLink($db,$id,'confirm',$address);
    rejected(fn()=>makeAccountLink($db,$id,'reset',$address));
    rejected(fn()=>finishAccountChange($db,'reset',$token,$next));
    finishAccountChange($db,'confirm',$token);
    check(accountContact($db,$id)['email'] === $address);
    rejected(fn()=>finishAccountChange($db,'confirm',$token));
    $old = makeAccountLink($db,$id,'reset',$address);
    $link = makeAccountLink($db,$id,'reset',null,1);
    rejected(fn()=>finishAccountChange($db,'reset',$old,$next));
    sql($db,'UPDATE miga_contacts SET reset_until=0 WHERE user_id=?',[$id]);
    rejected(fn()=>finishAccountChange($db,'reset',$link,$next));
    $seed = bin2hex(random_bytes(16));
    [$epoch] = factorAction($db,'enable',$id,'',totp(totpSecret($id,$seed),intdiv(time(),30)),$seed);
    $token = makeAccountLink($db,$id,'reset',$address);
    rejected(fn()=>finishAccountChange($db,'reset',$token,$password));
    finishAccountChange($db,'reset',$token,$next);
    rejected(fn()=>finishAccountChange($db,'reset',$token,$password));
    check(sql($db,'SELECT epoch FROM miga_security WHERE user_id=?',[$id])->fetchColumn() !== $epoch);
    $user = checkPassword($db,$name,$next);
    check((bool)$user['otp']);
    $token = makeAccountLink($db,$id,'reset',$address);
    finishAccountChange($db,'change-password','',$password,$user);
    rejected(fn()=>finishAccountChange($db,'reset',$token,$next));
    rejected(fn()=>finishAccountChange($db,'change-password','',$next,$user));
    check((bool)checkPassword($db,$name,$password)['otp']);
    $input = ['base'=>'https://example.org','host'=>'smtp.example.org','port'=>'587','mode'=>'starttls',
        'sender'=>$address,'login'=>'','enabled'=>true];
    check(smtpConfiguration([],$input,'')['port'] === 587);
    $sealed = smtpConfiguration([],['login'=>'qa/test']+$input,$password);
    check(smtpPassword($sealed) === $password);
    rejected(fn()=>smtpPassword(['host'=>'other.example.org']+$sealed));
    rejected(fn()=>smtpPassword(['secret'=>'bad']+$sealed));
    rejected(fn()=>smtpConfiguration([],['base'=>'http://example.org']+$input,''));
    rejected(fn()=>smtpConfiguration([],['mode'=>'plain']+$input,''));
    rejected(fn()=>smtpConfiguration([],['login'=>'mail']+$input,''));
}

function testSecurity(PDO $db): void {
    check($db->query('SHOW TABLES')->fetchAll() === []);
    check(tablePrefix('miga_') === 'miga_');
    check(tablePrefix('Test42_') === 'Test42_');
    foreach (['', '123', 'bad-name', 'bad prefix', 'a;', str_repeat('a',33)] as $invalid)
        rejected(fn()=>tablePrefix($invalid));
    migrate($db, 0);
    check(schema($db) === SCHEMA);
    testCaptcha($db);
    $test = '12345678901234567890';
    check(base32Secret($test) === 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    foreach ([59=>'287082',1111111109=>'081804',1234567890=>'005924',20000000000=>'353130'] as $time=>$expected)
        check(totp($test,intdiv($time,30)) === $expected);
    $session = ['user'=>1,'started'=>0,'seen'=>100,'epoch'=>''];
    check(!sessionExpired($session, 101));
    check(sessionExpired($session, 100 + IDLE_SECONDS));
    check(sessionExpired(['seen'=>SESSION_SECONDS] + $session, SESSION_SECONDS));
    check(sessionExpired(['user'=>1], 15));

    $password = bin2hex(random_bytes(16));
    sql($db, "INSERT INTO miga_users(name,password_hash,state) VALUES(?,?,'active')",
        ['TestUser',password_hash($password,PASSWORD_DEFAULT)]);
    $id = (int)$db->lastInsertId();
    check(!checkPassword($db,'TestUser',$password)['otp']);
    $seed = bin2hex(random_bytes(16));
    $secret = totpSecret($id, $seed);
    $code = totp($secret, intdiv(time(),30));
    rejected(fn()=>factorAction($db,'enable',$id,'','',$seed));
    [$epoch,$codes] = factorAction($db,'enable',$id,'',$code,$seed);
    check(count(array_unique($codes)) === 8);
    check((bool)checkPassword($db,'TestUser',$password)['otp']);
    rejected(fn()=>factorAction($db,'verify',$id,$epoch,$code));
    $future = totp($secret,intdiv(time(),30)+1);
    check(factorAction($db,'verify',$id,$epoch,$future)[0] === $epoch);
    rejected(fn()=>factorAction($db,'verify',$id,$epoch,$future));
    factorAction($db,'verify',$id,$epoch,$codes[0]);
    rejected(fn()=>factorAction($db,'verify',$id,$epoch,$codes[0]));
    [$next,$new] = factorAction($db,'replace',$id,$epoch,$codes[1]);
    check($epoch !== $next);
    rejected(fn()=>factorAction($db,'verify',$id,$epoch,$new[0]));
    rejected(fn()=>factorAction($db,'verify',$id,$next,$codes[2]));
    factorAction($db,'disable',$id,$next,$new[0]);
    check(!checkPassword($db,'TestUser',$password)['otp']);

    throttle($db,'test','account',1,60);
    rejected(fn()=>throttle($db,'test','account',1,60),Throttled::class);
    sql($db,'UPDATE miga_limits SET expires=0 WHERE bucket=?',[bucketKey('test','account')]);
    throttle($db,'test','account',1,60);
    publish($db,$id,'Demo','universal',['apps'=>'','domains'=>'example.org','ips'=>''],0,0);
    $list = (int)$db->lastInsertId();
    $request = ['id'=>$list,'key'=>importKey($db,$list),'device'=>hash('sha256','example')];
    confirmImport($db,$request);
    confirmImport($db,$request);
    check((int)$db->query('SELECT COUNT(*) FROM miga_imports')->fetchColumn() === 1);
    check((int)$db->query("SELECT COUNT(*) FROM miga_audit WHERE event='factor.enable'")->fetchColumn() === 1);
    testRecovery($db);
    echo "Security checks passed\n";
}
