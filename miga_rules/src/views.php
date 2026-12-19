<?php
declare(strict_types=1);

function icon(string $key): string {
    $paths = [
        'users' => 'M14 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0M3 21a7 6 0 0 1 14 0M17 4a4 4 0 0 1 0 8M18 15q4 2 4 6',
        'mail' => 'M3 5h18v14H3zM3 6l9 7 9-7',
        'shield' => 'M12 2L3.5 5.5V11Q4 18 12 22q8-4 8.5-11V5.5zM8 12l3 3 5-6',
        'key' => 'M14 3a6 6 0 1 1-3 11L4 21H2v-4l7-7a6 6 0 0 1 5-7M16 7h.1',
        'update' => 'M3 11a9 9 0 1 1 2 7M3 5v6h6M12 8v8m-3-3 3 3 3-3',
        'send' => 'M22 2L2 10l8 4 4 8zM10 14 22 2',
        'inbox' => 'M3 13l3-9h12l3 9v7H3zM3 13h5l2 3h4l2-3h5M9 9l2 2 4-4',
        'grid' => 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
        'book' => 'M5 20V5q0-2 2-2h12v18H7a2 2 0 0 1 0-4h12M9 7h6M9 11h4',
        'download' => 'M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5',
        'settings' => 'M3 7h4m4 0h10M3 17h10m4 0h4M11 7a2 2 0 1 0-4 0 2 2 0 1 0 4 0M17 17a2 2 0 1 0-4 0 2 2 0 1 0 4 0',
        'logout' => 'M10 4H4v16h6M10 12h11m-5-5 5 5-5 5',
        'user' => 'M16 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0M4 21a8 7 0 0 1 16 0',
        'plus' => 'M5 12h14M12 5v14',
        'search' => 'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0m-2 5 6 6',
        'windows' => 'M3 4.5 10.5 3.5V11H3zM13.5 3 21 2v9h-7.5zM3 14h7.5v7L3 20zM13.5 14H21v8l-7.5-1z',
        'android' => 'M3 17a9 9 0 1 1 18 0zM6 4l2.5 4.5M18 4l-2.5 4.5M8 13h.4m7.2 0h.4',
        'universal' => 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2q-8 10 0 20 8-10 0-20',
        'list' => 'M9 6h11M9 12h11M9 18h11M4 6h.5M4 12h.5M4 18h.5',
        'arrow' => 'M9 5l7 7-7 7',
        'back' => 'M20 12H4m7-7-7 7 7 7',
        'link' => 'M10 14l4-4m-5 0 4-4a4 4 0 1 1 6 6l-3 3m-1-1-4 4a4 4 0 1 1-6-6l3-3',
        'copy' => 'M8 8h12v13H8zM4 16H3V3h12v1',
        'tick' => 'M4 12l5 5L20 6',
        'close' => 'M6 6l12 12M18 6 6 18',
    ];
    return '<svg aria-hidden="true" class="icon i-'.$key.'" viewBox="0 0 24 24"><path d="'.$paths[$key].'"/></svg>';
}

function navigation(string $page, ?array $user): void {
    $links = ['catalog'=>['grid','Каталог'], 'publish'=>['book','Публикации'], 'download'=>['download','Скачать MIGA']];
    if (!empty($user['admin'])) $links['admin'] = ['settings','Управление'];
    if (in_array($page, ['upgrade','audit'], true)) $page = 'admin';
    echo '<header><div class="wrap bar"><a class="brand" href="?" aria-label="M.I.G.A. — каталог правил">',
        '<img src="favicon.ico?v=2" width="38" height="38" alt="">M.I.G.A.</a>';
    echo '<nav aria-label="Основное меню">';
    foreach ($links as $slug => [$glyph,$label]) {
        echo '<a href="?p=',$slug,'"', $slug === $page ? ' aria-current="page"' : '', '>',icon($glyph),$label,'</a>';
    }
    echo '</nav><div class="account">';
    if ($user) {
        echo '<a class="profile" href="?p=security" title="Безопасность учётной записи"><span>',
            icon('user'),h($user['name']),'</span></a>';
        form('logout');
        echo '<button class="plain" title="Выйти" aria-label="Выйти">',icon('logout'),'</button></form>';
    } else echo '<a class="button secondary" href="?p=login">',icon('user'),'Войти</a>';
    echo '</div></div></header>';
}

function illustration(): void {
    ?>
    <svg class="flow" aria-hidden="true" viewBox="0 0 590 220" fill="none">
        <defs>
            <linearGradient id="route"><stop stop-color="#347efe" stop-opacity="0"/><stop offset=".47" stop-color="#479aff"/><stop offset=".73" stop-color="#3ce3dd"/><stop offset="1" stop-color="#218ee0" stop-opacity="0"/></linearGradient>
            <linearGradient id="tile" x2=".84" y2="1"><stop stop-color="#3685fa"/><stop offset="1" stop-color="#1341b8"/></linearGradient>
            <linearGradient id="edge"><stop stop-color="#53e3ff"/><stop offset="1" stop-color="#6986ff"/></linearGradient>
            <pattern id="dots" width="20" height="20" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1" fill="#609de5" opacity=".3"/></pattern>
            <path id="layer" d="M-75 0q-10-6 0-12l64-36q11-6 22 0l64 36q10 6 0 12L11 36q-11 6-22 0z"/>
            <g id="pin"><circle r="8" fill="currentColor" opacity=".17"/><circle r="3.8" fill="currentColor"/><circle r="1.7" fill="white"/></g>
        </defs>
        <path fill="url(#dots)" d="M0 0h590v220H0z"/>
        <g stroke="url(#route)" stroke-width="1.5">
            <path d="M0 42h162q10 0 20 10l48 48q10 10 20 10h340"/>
            <path d="M0 110h396q10 0 20-10l48-48q10-10 20-10h106"/>
            <path d="M0 182h162q10 0 20-10l52-52q10-10 20-10h142q10 0 20 10l52 52q10 10 20 10h102"/>
            <path d="M40 78h120l32 32-32 32H10M95 202h100l80-80h111l80-80h124" opacity=".38"/>
        </g>
        <g color="#58aaff"><use href="#pin" x="142" y="42"/><use href="#pin" x="202" y="152"/><use href="#pin" x="102" y="110"/></g>
        <g color="#48e2d9"><use href="#pin" x="442" y="74"/><use href="#pin" x="502" y="182"/><use href="#pin" x="482" y="110"/></g>
        <g transform="translate(324 94)" stroke-width="1.7">
            <use href="#layer" y="52" fill="#103464" stroke="url(#edge)"/>
            <use href="#layer" y="26" fill="#1757bb" stroke="url(#edge)"/>
            <use href="#layer" fill="url(#tile)" stroke="#84cfff"/>
            <path transform="matrix(1 .56 -1 .56 0 -6)" d="M-18 15v-30h8L0 1l10-16h8v30h-7V-4L0 13-11-4v19z" fill="#fff"/>
        </g>
    </svg>
    <?php
}

function badge(string $platform): string {
    return '<span class="badge '.h($platform).'">'.icon($platform).h(PLATFORMS[$platform]).'</span>';
}

function guide(): void {
    ?>
    <aside class="panel guide">
        <h2><?=icon('link')?>Как подключить</h2>
        <ol>
            <li>Откройте <b>Настройки</b> в MIGA.</li>
            <li>Вставьте адрес в поле <b>«Источник правил»</b> и сохраните его.
                <div class="source" hidden><input readonly aria-label="Адрес репозитория">
                    <button type="button" class="plain" aria-label="Скопировать адрес" title="Скопировать адрес"><?=icon('copy')?></button>
                </div>
                <small role="status"></small>
            </li>
            <li>В разделе <b>«Списки правил»</b> нажмите <b>«Из каталога»</b> и выберите список.</li>
        </ol>
        <a class="more" href="?p=download"><?=icon('download')?>Скачать MIGA<?=icon('arrow')?></a>
    </aside>
    <?php
}

function showCatalog(PDO $db, ?array $user): void {
    $q = trim($_GET['q'] ?? '');
    $platform = $_GET['platform'] ?? '';
    $id = (int)($_GET['id'] ?? 0);
    $num = (int)($_GET['page'] ?? 1);
    $items = catalog($db, $platform, $q, $id, $num, true, true);
    $filters = ['q'=>$q,'platform'=>$platform,'page'=>$num];
    if ($id) {
        echo '<a class="back" href="?', h(http_build_query($filters)), '">',icon('back'),'К каталогу</a>';
        if (!$items) { echo '<h1>Список не найден</h1>'; return; }
        $item = $items[0];
        echo '<div class="layout"><div><div class="heading"><h1>',h($item['name']),'</h1>',badge($item['platform']),'</div>',
            '<p class="meta">Автор · ',h($item['author']),' <span>Версия · ',h($item['version']),'</span>',
            '<span>Скачиваний · ',h($item['downloads']),'</span></p>';
        if ($user && $user['name'] === $item['author'])
            echo '<a class="button secondary" href="?p=publish&amp;id=',$id,'">Опубликовать новую версию</a>';
        foreach (['apps'=>'Приложения','domains'=>'Домены','ips'=>'Адреса IPv4'] as $key=>$title) {
            if (!$item[$key]) continue;
            echo '<section class="panel rules"><h2>',$title,' <small>',count($item[$key]),'</small></h2>',
                '<pre>',h(implode("\n",$key === 'apps' ? applicationLines($item) : $item[$key])),'</pre></section>';
        }
        echo '</div>';
        guide();
        echo '</div>';
        return;
    }
    ?>
    <section class="hero">
        <?php illustration(); ?>
        <div>
            <h1>Каталог правил</h1>
            <p>Готовые списки маршрутизации для MIGA на Windows и Android</p>
            <a class="button" href="?p=publish"><?=icon('plus')?>Опубликовать список</a>
        </div>
    </section>
    <div class="layout">
        <section class="panel results" aria-label="Списки правил">
            <form class="search">
                <label><?=icon('search')?><input name="q" type="search" placeholder="Поиск по названию или автору" aria-label="Название или автор" value="<?=h($q)?>"></label>
                <?php selectBox('platform','Платформа',[''=>'Все платформы'] + PLATFORMS,$platform); ?>
                <button>Найти</button>
            </form>
            <?php
            if ($q !== '' || $platform !== '') echo '<a class="reset" href="?">Сбросить фильтры</a>';
            if (!$items) echo '<div class="empty">',icon('search'),'<h2>Списки не найдены</h2><a href="?">Открыть весь каталог</a></div>';
            else {
                ?>
                <table>
                    <thead><tr><th>Название</th><th>Автор</th><th>Платформа</th><th>Правил</th><th>Версия</th><th title="Устройства, на которых сохранён список">Скачиваний</th><th aria-label="Просмотр"></th></tr></thead>
                    <tbody>
                    <?php foreach ($items as $item): ?>
                        <tr>
                            <td><a class="name" href="?<?=h(http_build_query(['id'=>$item['id']] + $filters))?>">
                                <span class="file <?=h($item['platform'])?>"><?=icon('list')?></span><?=h($item['name'])?>
                            </a></td>
                            <td class="author"><span class="mobile">Автор · </span><?=h($item['author'])?></td>
                            <td><?=badge($item['platform'])?></td>
                            <td><span class="mobile">Правил · </span><?=h($item['rule_count'])?></td>
                            <td><span class="mobile">Версия · </span><?=h($item['version'])?></td>
                            <td class="downloads-count"><span class="mobile">Скачиваний · </span><?=h($item['downloads'])?></td>
                            <td><?=icon('arrow')?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
                <?php
            }
            $total = (int)($items[0]['total'] ?? 0);
            echo '<div class="pager"><span>', $items ? 'Всего списков · ' . $total : '', '</span>';
            if ($num > 1 || $total > 20) {
                foreach ([$num-1=>'← Назад',$num=>'Страница '.$num,$num+1=>'Дальше →'] as $n=>$label) {
                    if ($n === $num) echo '<span>',$label,'</span>';
                    elseif ($n > 0 && ($n < $num || $num*20 < $total))
                        echo '<a href="?',h(http_build_query(['page'=>$n]+$filters)),'">',$label,'</a>';
                }
            }
            echo '</div></section>';
            guide();
            ?>
    </div>
    <?php
}
