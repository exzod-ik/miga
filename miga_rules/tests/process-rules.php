<?php
declare(strict_types=1);
require_once __DIR__.'/../src/repository.php';

function verifyPortal(bool $ok): void {
    if (!$ok) throw new RuntimeException('Failed at line '.debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS,1)[0]['line']);
}

function blocked(callable $fn): void {
    try { $fn(); }
    catch (InvalidArgumentException) { return; }
    throw new RuntimeException('Expected rejection');
}

$apps = ['apps'=>"a.exe /children\nb.exe",'domains'=>'','ips'=>''];
$parsed = rules('windows', $apps);
foreach (['patcher.pae', 'App.V2.custom', str_repeat('я', 251).'.exe'] as $valid)
    verifyPortal(rules('windows', array_replace($apps, ['apps'=>$valid]))['apps'] === [$valid]);
foreach (['app', '.pae', 'app.', 'dir/app.exe', 'x?.pae', str_repeat('я',252).'.exe'] as $bad)
    blocked(fn() => rules('windows', array_replace($apps, ['apps'=>$bad])));
verifyPortal($parsed['apps'] === ['a.exe','b.exe'] && $parsed['childApps'] === ['a.exe']);
verifyPortal(applicationLines($parsed) === ['a.exe /children','b.exe']);
verifyPortal(!isset(rules('windows', array_replace($apps,['apps'=>'a.exe']))['childApps']));
blocked(fn() => rules('windows', array_replace($apps,['apps'=>"a.exe\nA.exe /children"])));
foreach (['exe', 'pae'] as $ext) {
    $one = "Игра.$ext";
    $two = "игра.$ext";
    foreach (["$one\n$two /children", "$two /children\n$one"] as $mixed)
        blocked(fn() => rules('windows', array_replace($apps, ['apps'=>$mixed])));
    foreach (['', ' /children'] as $suffix) {
        $same = rules('windows', array_replace($apps, ['apps'=>"$one$suffix\n$two$suffix"]));
        verifyPortal(applicationLines($same) === [$one.$suffix]);
    }
}
blocked(fn() => rules('android', $apps));
blocked(fn() => rules('universal', $apps));
$cases = file(__DIR__.'/../../miga_android/core/src/test/resources/android-ipv4.tsv', FILE_IGNORE_NEW_LINES);
verifyPortal(is_array($cases) && count($cases) > 0);
foreach ($cases as $line) {
    [$rule, $accepted] = explode("\t", $line);
    $input = ['apps'=>'', 'domains'=>'', 'ips'=>$rule];
    verifyPortal(rules('windows', $input)['ips'] === [$rule]);
    foreach (['android', 'universal'] as $platform) {
        if ($accepted === '1') verifyPortal(rules($platform, $input)['ips'] === [$rule]);
        else blocked(fn() => rules($platform, $input));
    }
}
echo "Process rules OK\n";
