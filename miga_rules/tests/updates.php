<?php
declare(strict_types=1);
require __DIR__.'/../src/repository.php';

$hash = str_repeat('a',64);
foreach (['windows'=>'msi','android'=>'apk'] as $os=>$ext) {
    $tag = ($os === 'android' ? 'android-' : '').'1.3.1';
    $link = "https://github.com/exzod-ik/miga/releases/tag/$tag";
    $get = function($endpoint) use ($tag,$hash) {
        assert($endpoint === "https://api.github.com/repos/exzod-ik/miga/releases/tags/$tag");
        $file = ['state'=>'uploaded','browser_download_url'=>'https://github.com/example','size'=>1234,'digest'=>"sha256:$hash"];
        return ['tag_name'=>$tag,'assets'=>[['name'=>'a.apk']+$file,['name'=>'a.msi']+$file]];
    };
    $files = githubRelease($link,$os,$get);
    assert(count($files) === 1 && $files[0]['name'] === "a.$ext" && $files[0]['version'] === '1.3.1');
    $row = [$os.'_url'=>$link];
    assert(publishedUpdate($row,$os) === null);
    $row[$os.'_release'] = json_encode(releaseMetadata($link,'1.3.1','1234',$hash,''));
    assert(publishedUpdate($row,$os)['sha256'] === $hash);
    try { githubRelease(str_replace('github.com','github.com@example.org',$link),$os,$get); assert(false); }
    catch (InvalidArgumentException) {}
}
assert(releaseMetadata('','','','','') === null);
try { releaseMetadata('https://example.org','1.1.2','2','bad',''); assert(false); }
catch (InvalidArgumentException) {}
if (in_array('sqlite', PDO::getAvailableDrivers(), true)) {
    $db = new PDO('sqlite::memory:');
    sql($db, 'CREATE TABLE miga_settings (id INTEGER PRIMARY KEY, version INTEGER, windows_url TEXT, android_url TEXT)');
    sql($db, 'INSERT INTO miga_settings VALUES (1,6,?,?)',['https://example.org/windows','https://example.org/android']);
    migrate($db,6);
    assert(schema($db) === SCHEMA);
    $options = sql($db,'SELECT * FROM miga_settings')->fetch();
    assert($options['windows_url'] === 'https://example.org/windows' && publishedUpdate($options,'windows') === null);
    sql($db, 'UPDATE miga_settings SET android_release=?',[$row['android_release']]);
    migrate($db,6);
    $options = sql($db,'SELECT * FROM miga_settings')->fetch();
    assert(publishedUpdate($options,'windows') === null && publishedUpdate($options,'android')['version'] === '1.3.1');
    echo "Migration OK\n";
}
echo "Updates OK\n";
