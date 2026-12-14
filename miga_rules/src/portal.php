<?php
declare(strict_types=1);

function portalFetch(string $path): string {
    ensure(extension_loaded('openssl') && ini_get('allow_url_fopen'), 'Для обновления включите OpenSSL и allow_url_fopen.');
    $context = stream_context_create(['http'=>['timeout'=>8, 'follow_location'=>0,
        'header'=>"User-Agent: MIGA-Portal\r\nAccept: application/vnd.github.raw+json\r\n"]]);
    $url = 'https://api.github.com/repos/exzod-ik/miga/contents/miga_rules/'.$path.'?ref=master';
    $body = @file_get_contents($url,false,$context,0,1048577);
    if ($path === 'release.json' && preg_match('~^HTTP/\S+ 404 ~',$http_response_header[0] ?? ''))
        throw new InvalidArgumentException('Описание выпуска ещё не опубликовано на GitHub или недоступно.');
    ensure(is_string($body) && strlen($body) <= 1048576 && preg_match('~^HTTP/\S+ 200 ~',$http_response_header[0] ?? ''),
        'Не удалось получить обновление. Проверьте доступ к api.github.com и наличие выпуска портала в master.');
    return $body;
}

function portalManifest(string $body): array {
    $data = json_decode($body,true,6);
    $error = 'Некорректное описание выпуска портала.';
    ensure(is_array($data) && is_string($data['version'] ?? null) && preg_match('/^\d+\.\d+\.\d+$/D',$data['version'])
        && is_int($data['schema'] ?? null) && is_string($data['changes'] ?? null)
        && is_array($data['files'] ?? null) && count($data['files']) <= 64,$error);
    foreach ($data['files'] as $name=>$hash) {
        ensure(is_string($name) && preg_match('~^(public/(index\.php|api\.php|favicon\.ico|style\.css)|src/[a-z][a-z0-9-]*\.php)$~D',$name)
            && is_string($hash) && preg_match('/^[a-f0-9]{64}$/D',$hash),$error);
    }
    foreach (['public/index.php','public/api.php','src/repository.php','src/portal.php'] as $name)
        ensure(isset($data['files'][$name]),$error);
    return $data;
}

function portalHash(string $name, string $body): string {
    return hash('sha256',str_ends_with($name,'.ico') ? $body : str_replace("\r\n","\n",$body));
}

function portalPage(): void {
    $local = portalManifest((string)@file_get_contents(__DIR__.'/../release.json'));
    echo '<section class="panel"><h2>Портал ',h($local['version']),'</h2><p>Версия базы данных ',SCHEMA,'</p>';
    try {
        $body = portalFetch('release.json');
        $remote = portalManifest($body);
        if (version_compare($remote['version'],$local['version'],'<=')) {
            echo '<p>Новых версий нет.</p>';
        } else {
            echo '<h3>Доступна версия ',h($remote['version']),'</h3><p>',nl2br(h($remote['changes'])),'</p>';
            if ($remote['schema'] < SCHEMA) echo '<p>Установлена более новая версия базы данных.</p>';
            else {
                form('portal-update');
                if ($remote['schema'] > SCHEMA) {
                    echo '<p>База будет обновлена до версии ',h($remote['schema']),'. Сохраните резервную копию перед обновлением.</p>';
                    migrationFields();
                }
                echo '<input type="hidden" name="release" value="',hash('sha256',$body),'">';
                submit('Обновить портал');
            }
        }
    } catch (InvalidArgumentException $e) {
        echo '<p role="alert">',h($e->getMessage()),'</p>';
    }
    echo '<a href="?p=upgrade">Проверить ещё раз</a></section>';
}

function portalStage(string $path, string $bytes): string {
    $temp = dirname($path).'/.miga-'.bin2hex(random_bytes(16)).(str_ends_with($path,'.php') ? '.php' : '.tmp');
    $out = @fopen($temp,'xb');
    ensure($out !== false,'Разрешите PHP запись в каталоги портала на время обновления.');
    try {
        $ok = fwrite($out,$bytes) === strlen($bytes) && fflush($out);
    } finally {
        fclose($out);
    }
    if (!$ok || @file_get_contents($temp) !== $bytes) {
        @unlink($temp);
        throw new InvalidArgumentException('Не удалось записать файлы обновления.');
    }
    return $temp;
}

function portalInstall(string $root, bool $flat, string $expected, $lock, ?callable $fetch = null, ?PDO $db = null): string {
    ensure(function_exists('token_get_all'),'Включите расширение PHP Tokenizer.');
    $fetch ??= portalFetch(...);
    $manifest = $root.'/release.json';
    $before = (string)@file_get_contents($manifest);
    $local = portalManifest($before);
    $body = $fetch('release.json');
    ensure(hash_equals(hash('sha256',$body),$expected),'Выпуск изменился. Обновите страницу.');
    $remote = portalManifest($body);
    ensure(version_compare($remote['version'],$local['version'],'>') && $remote['schema'] >= SCHEMA
        && $local['schema'] === SCHEMA && !array_diff_key($local['files'],$remote['files']),
        'Этот выпуск требует ручного обновления.');
    ensure(!is_link($manifest) && !is_link($root.'/src') && ($flat || !is_link($root.'/public')),
        'Автообновление не поддерживает символические ссылки.');
    if ($remote['schema'] > SCHEMA) {
        ensure(isset($remote['files']['src/migrations.php']) && $db !== null,'Для миграции требуется подключение к базе.');
    }
    $pending = $backup = $done = [];
    try {
        foreach ($remote['files'] as $name=>$hash) {
            $path = $root.'/'.($flat && str_starts_with($name,'public/') ? basename($name) : $name);
            $known = $local['files'][$name] ?? null;
            $old = is_file($path) ? @file_get_contents($path) : null;
            ensure(!is_link($path) && ($known === null ? !file_exists($path) :
                is_string($old) && portalHash($name,$old) === $known),'Обнаружены локальные изменения в '.$name.'. Установка остановлена.');
            if ($known === $hash) continue;
            $bytes = $fetch($name);
            ensure(portalHash($name,$bytes) === $hash,'Контрольная сумма не совпала. Повторите проверку.');
            if (str_ends_with($name,'.php')) {
                ensure(str_starts_with($bytes,'<?php'),'Неверный формат PHP.');
                token_get_all($bytes,TOKEN_PARSE);
            }
            $pending[$path] = portalStage($path,$bytes);
            $backup[$path] = $old === null ? null : portalStage($path,$old);
        }
        $pending[$manifest] = portalStage($manifest,$body);
        $backup[$manifest] = portalStage($manifest,$before);
        ignore_user_abort(true);
        ensure(flock($lock,LOCK_EX | LOCK_NB),'Портал занят. Повторите попытку.');
        ensure(file_get_contents($manifest) === $before,'Версия уже изменилась. Обновите страницу.');
        foreach ($pending as $path=>$temp) {
            if (is_file($path) && PHP_OS_FAMILY !== 'Windows')
                ensure(@chmod($temp,fileperms($path) & 0777),'Не удалось сохранить права доступа.');
            ensure(@rename($temp,$path),'Не удалось заменить файлы. Проверьте права PHP.');
            $done[] = $path;
            if (function_exists('opcache_invalidate')) @opcache_invalidate($path,true);
        }
        if ($remote['schema'] > SCHEMA)
            migratePortal($db,SCHEMA,$remote['schema'],require $root.'/src/migrations.php');
        return $remote['version'];
    } catch (Throwable $e) {
        $restored = true;
        foreach (array_reverse($done) as $path) {
            if ($backup[$path] === null ? !@unlink($path) : !@rename($backup[$path],$path)) {
                $restored = false;
                unset($backup[$path]);
            }
            if (function_exists('opcache_invalidate')) @opcache_invalidate($path,true);
        }
        ensure($restored,'Откат не завершён. Восстановите файлы портала из резервной копии.');
        throw $e instanceof InvalidArgumentException ? $e : new InvalidArgumentException('Не удалось установить выпуск. Проверьте версию PHP и права записи.');
    } finally {
        foreach (array_merge(array_values($pending),array_values($backup)) as $file)
            if ($file !== null && is_file($file)) @unlink($file);
    }
}
