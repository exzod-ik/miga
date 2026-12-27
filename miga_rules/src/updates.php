<?php
declare(strict_types=1);

function releaseMetadata(string $url, string $version, string $size, string $hash, string $changes): ?array {
    if ($version === '' && $size === '' && $hash === '' && $changes === '') return null;
    ensure($url !== '' && preg_match('/^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})$/D', $version) === 1,
        'Укажите ссылку и версию в формате 1.2.3.');
    ensure(ctype_digit($size) && (int)$size > 0 && (int)$size <= 536870912, 'Укажите размер в байтах до 512 МБ.');
    ensure(preg_match('/^[a-f0-9]{64}$/iD', $hash) === 1, 'Нужен SHA-256 из 64 шестнадцатеричных символов.');
    ensure(strlen($changes) <= 32768, 'Сократите описание до 32 КБ.');
    return ['version'=>$version, 'size'=>(int)$size, 'sha256'=>strtolower($hash), 'changes'=>$changes];
}

function windowsSetupUrl(string $url): bool {
    return str_ends_with(strtolower((string)parse_url($url, PHP_URL_PATH)), '.exe');
}

function publishedUpdate(array $options, string $platform, string $format = ''): ?array {
    ensure(isset(CLIENTS[$platform]));
    $data = $options[$platform.'_release'] ?? null;
    if (!$data) return null;
    if ($platform === 'windows' && ($format !== 'exe' || !windowsSetupUrl($options['windows_url']))) return null;
    return ['url'=>$options[$platform.'_url']] + json_decode($data,true,8,JSON_THROW_ON_ERROR);
}

function githubRelease(string $link, string $platform, ?callable $get = null): array {
    ensure(isset(CLIENTS[$platform]));
    ensure(preg_match('~^https://github\.com/([a-zA-Z0-9-]+)/([a-zA-Z0-9_.-]+)/releases/tag/((?:android-)?v?(\d{1,5}\.\d{1,5}\.\d{1,5}))/?$~D',
        trim($link), $parts) === 1 && !in_array($parts[2],['.','..'],true), 'Укажите ссылку GitHub на релиз с номером версии.');
    [, $owner, $repo, $tag, $version] = $parts;
    $endpoint = "https://api.github.com/repos/$owner/$repo/releases/tags/$tag";
    if ($get === null) {
        $context = stream_context_create(['http'=>['timeout'=>12, 'follow_location'=>0,
            'header'=>"User-Agent: MIGA-Portal\r\nAccept: application/vnd.github+json\r\n"]]);
        $body = @file_get_contents($endpoint,false,$context,0,2097153);
        ensure(is_string($body) && strlen($body) <= 2097152, 'Не удалось получить релиз через GitHub API.');
        $release = json_decode($body,true,32,JSON_THROW_ON_ERROR);
    } else $release = $get($endpoint);
    ensure(($release['tag_name'] ?? '') === $tag && empty($release['draft']) && empty($release['prerelease']),
        'Требуется опубликованный стабильный релиз.');
    $files = [];
    $suffix = $platform === 'windows' ? '.exe' : '.apk';
    foreach ($release['assets'] ?? [] as $asset) {
        if (($asset['state'] ?? '') !== 'uploaded' || !str_ends_with(strtolower($asset['name']),$suffix)) continue;
        if ($platform === 'windows' && strcasecmp($asset['name'], 'MIGA-Setup.exe') !== 0) continue;
        $url = $asset['browser_download_url'];
        if (!str_starts_with($url,'https://github.com/')) continue;
        $files[] = ['name'=>$asset['name'], 'url'=>$url, 'version'=>$version, 'size'=>$asset['size'],
            'sha256'=>preg_match('/^sha256:([a-f0-9]{64})$/iD',$asset['digest'] ?? '',$m) ? $m[1] : '',
            'changes'=>$release['body'] ?? ''];
    }
    ensure(count($files) > 0, "В релизе нет файла $suffix.");
    return $files;
}
