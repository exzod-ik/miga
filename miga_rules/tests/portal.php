<?php
declare(strict_types=1);
require __DIR__.'/../src/repository.php';
require __DIR__.'/../src/portal.php';

function verifyPortal(bool $ok): void {
    if (!$ok) throw new RuntimeException('Failed at line '.debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS,1)[0]['line']);
}

function blocked(callable $fn): void {
    try { $fn(); }
    catch (InvalidArgumentException) { return; }
    throw new RuntimeException('Expected rejection');
}

$source = dirname(__DIR__);
$manifest = portalManifest(file_get_contents($source.'/release.json'));
verifyPortal($manifest['schema'] === SCHEMA);
foreach ($manifest['files'] as $name=>$digest)
    verifyPortal(portalHash($name,file_get_contents($source.'/'.$name)) === $digest);
foreach (['../config.php','src/../index.php','config.php','public/security.key','src/.htaccess'] as $bad) {
    $invalid = $manifest;
    $invalid['files'][$bad] = str_repeat('0',64);
    blocked(fn()=>portalManifest(json_encode($invalid)));
}

$db = new PDO('sqlite::memory:');
$db->exec("CREATE TABLE miga_settings(id INT,version INT,windows_release TEXT,registration TEXT);
    INSERT INTO miga_settings VALUES(1,6,'existing','moderated')");
migrate($db,6);
verifyPortal(schema($db) === 7 && sql($db,'SELECT windows_release FROM miga_settings')->fetchColumn() === 'existing');
verifyPortal(sql($db,'SELECT android_release FROM miga_settings')->fetchColumn() === null);
$steps = require $source.'/src/migrations.php';
$db->exec('ALTER TABLE miga_settings DROP COLUMN android_release');
blocked(fn()=>migratePortal($db,7,9,[8=>$steps[7]]));
verifyPortal(schema($db) === 7 && !array_key_exists('android_release',sql($db,'SELECT * FROM miga_settings')->fetch()));

foreach ([true,false] as $flat) {
    $dir = sys_get_temp_dir().'/miga-test-'.bin2hex(random_bytes(10));
    mkdir($dir);
    mkdir($dir.'/src');
    if (!$flat) mkdir($dir.'/public');
    $target = fn($name)=>$dir.'/'.($flat && str_starts_with($name,'public/') ? basename($name) : $name);
    try {
        file_put_contents($dir.'/config.php','unchanged');
        file_put_contents($dir.'/security.key','key');
        $lock = fopen($dir.'/config.php','rb');
        verifyPortal(flock($lock,LOCK_SH));
        $old = $manifest;
        $old['version'] = '0.0.1';
        foreach ($old['files'] as $name=>$hash) {
            $bytes = file_get_contents($source.'/'.$name);
            if (in_array($name,['public/index.php','src/views.php'],true)) $bytes .= ' ';
            $old['files'][$name] = portalHash($name,$bytes);
            file_put_contents($target($name),$bytes);
        }
        $previous = json_encode($old);
        file_put_contents($dir.'/release.json',$previous);
        $next = $manifest;
        $next['schema'] = SCHEMA + 1;
        $body = json_encode($next);
        $fetch = fn($name)=>$name === 'release.json' ? $body : file_get_contents($source.'/'.$name);
        blocked(fn()=>portalInstall($dir,$flat,hash('sha256',$body),$lock,$fetch,$db));
        verifyPortal(file_get_contents($dir.'/release.json') === $previous);
        foreach ($old['files'] as $name=>$hash)
            verifyPortal(portalHash($name,file_get_contents($target($name))) === $hash);
        $digest = hash_file('sha256',$source.'/release.json');
        $fetch = fn($name)=>file_get_contents($source.'/'.$name);
        $bad = fn($name)=>$name === 'src/views.php' ? 'bad' : $fetch($name);
        blocked(fn()=>portalInstall($dir,$flat,$digest,$lock,$bad));
        blocked(fn()=>portalInstall($dir,$flat,str_repeat('0',64),$lock,$fetch));
        $css = $target('public/style.css');
        file_put_contents($css,'local');
        blocked(fn()=>portalInstall($dir,$flat,$digest,$lock,$fetch));
        verifyPortal(file_get_contents($css) === 'local');
        copy($source.'/public/style.css',$css);
        verifyPortal(portalInstall($dir,$flat,$digest,$lock,$fetch) === $manifest['version']);
        blocked(fn()=>portalInstall($dir,$flat,$digest,$lock,$fetch));
        $upgrade = $manifest;
        $upgrade['schema']++;
        $upgrade['version'] = '99.0.0';
        $migration = '<?php return ['.(SCHEMA+1).'=>static fn(PDO $db)=>static fn()=>null];';
        $upgrade['files']['src/migrations.php'] = portalHash('src/migrations.php',$migration);
        $payload = json_encode($upgrade);
        $get = fn($name)=>$name === 'release.json' ? $payload : ($name === 'src/migrations.php' ? $migration : $fetch($name));
        verifyPortal(portalInstall($dir,$flat,hash('sha256',$payload),$lock,$get,$db) === '99.0.0');
        verifyPortal(schema($db) === SCHEMA+1);
        $db->exec('UPDATE miga_settings SET version='.SCHEMA);
        fclose($lock);
        verifyPortal(file_get_contents($dir.'/config.php') === 'unchanged' && file_get_contents($dir.'/security.key') === 'key');
        foreach ($upgrade['files'] as $name=>$hash)
            verifyPortal(portalHash($name,file_get_contents($target($name))) === $hash);
    } finally {
        if (is_resource($lock)) fclose($lock);
        foreach (array_keys($manifest['files']) as $name) unlink($target($name));
        foreach (['config.php','security.key','release.json'] as $name) unlink($dir.'/'.$name);
        verifyPortal(rmdir($dir.'/src'));
        if (!$flat) verifyPortal(rmdir($dir.'/public'));
        verifyPortal(rmdir($dir));
    }
}
$apps = ['apps'=>"a.exe /children\nb.exe",'domains'=>'','ips'=>''];
$parsed = rules('windows', $apps);
verifyPortal($parsed['apps'] === ['a.exe','b.exe'] && $parsed['childApps'] === ['a.exe']);
verifyPortal(applicationLines($parsed) === ['a.exe /children','b.exe']);
verifyPortal(!isset(rules('windows', array_replace($apps,['apps'=>'a.exe']))['childApps']));
blocked(fn() => rules('windows', array_replace($apps,['apps'=>"a.exe\nA.exe /children"])));
blocked(fn() => rules('android', $apps));
blocked(fn() => rules('universal', $apps));
$catalogDb = new PDO('sqlite::memory:');
$catalogDb->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
$catalogDb->exec("CREATE TABLE miga_users(id INT,name TEXT,state TEXT);
    INSERT INTO miga_users VALUES(1,'Test','active');
    CREATE TABLE miga_lists(id INTEGER PRIMARY KEY, author_id INT, name TEXT, platform TEXT, version INT, rules TEXT)");
publish($catalogDb,1,'Apps','windows',$apps,0,0);
$first = catalog($catalogDb,'windows','',1,1)[0];
verifyPortal($first['version'] === 1 && $first['childApps'] === ['a.exe']);
$apps['apps'] = "a.exe\nb.exe /children";
publish($catalogDb,1,'Apps','windows',$apps,1,1);
$second = catalog($catalogDb,'windows','',1,1)[0];
verifyPortal($second['version'] === 2 && $second['apps'] === $first['apps'] && $second['childApps'] === ['b.exe']);
echo "Portal OK\n";
