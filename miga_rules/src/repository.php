<?php
declare(strict_types=1);

require_once __DIR__ . '/security.php';
require_once __DIR__ . '/updates.php';

const SCHEMA = 7;
const CONFIG = __DIR__ . '/../config.php';
const MODES = ['open' => 'Открытая', 'moderated' => 'С одобрением администратора', 'invite' => 'Только по приглашению'];
const CLIENTS = ['windows' => 'Windows', 'android' => 'Android'];
const PLATFORMS = CLIENTS + ['universal' => 'Универсальный'];

function ensure(bool $ok, string $message = 'Некорректные данные'): void {
    if (!$ok) throw new InvalidArgumentException($message);
}

final class RulesDatabase extends PDO {
    public function __construct(public readonly string $prefix, string $dsn, string $user, string $password) {
        parent::__construct($dsn, $user, $password, [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES=>false]);
    }
}

function tablePrefix(string $input): string {
    $prefix = trim($input);
    ensure(preg_match('/^[a-zA-Z][a-zA-Z0-9_]{0,31}$/D',$prefix) === 1,
        'Префикс должен начинаться с латинской буквы и содержать до 32 букв, цифр или знаков _.');
    return $prefix;
}

function checkFreeTables(RulesDatabase $db): void {
    $names = ['settings','users','lists','invites','import_key','imports','security','limits','audit','captcha','contacts','smtp'];
    $reserved = array_map(fn($name)=>strtolower($db->prefix . $name),$names);
    foreach ($db->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN) as $table)
        ensure(!in_array(strtolower($table),$reserved,true),'Этот префикс уже занят. Укажите другой префикс таблиц.');
}

function connectDb(array $config): RulesDatabase {
    ensure(preg_match('/^[a-zA-Z0-9_.:-]+$/D', $config['host']) === 1 &&
        preg_match('/^[a-zA-Z0-9_-]+$/D', $config['database']) === 1 &&
        $config['port'] >= 1 && $config['port'] <= 65535, 'Проверьте параметры базы данных');
    return new RulesDatabase(tablePrefix($config['prefix'] ?? 'miga_'),
        "mysql:host={$config['host']};port={$config['port']};dbname={$config['database']};charset=utf8mb4",
        $config['user'], $config['password']);
}

function sql(PDO $db, string $text, array $args = []): PDOStatement {
    if ($db instanceof RulesDatabase) $text = str_replace('miga_', $db->prefix, $text);
    $stmt = $db->prepare($text);
    $stmt->execute($args);
    return $stmt;
}

function schema(PDO $db): int {
    return (int)sql($db, 'SELECT version FROM miga_settings WHERE id=1')->fetchColumn();
}

function migrate(PDO $db, int $version): void {
    ensure($version >= 0 && $version <= SCHEMA, 'Версия базы данных выше версии приложения');
    if ($version < 1) {
        sql($db, "CREATE TABLE miga_settings (
            id TINYINT PRIMARY KEY, version INT NOT NULL, registration VARCHAR(16) NOT NULL,
            windows_url VARCHAR(1024) NOT NULL DEFAULT '', android_url VARCHAR(1024) NOT NULL DEFAULT '',
            windows_release MEDIUMTEXT NULL, android_release MEDIUMTEXT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        sql($db, "CREATE TABLE IF NOT EXISTS miga_users (
            id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, name VARCHAR(64) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL, state VARCHAR(16) NOT NULL, admin TINYINT NOT NULL DEFAULT 0
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        sql($db, "CREATE TABLE IF NOT EXISTS miga_lists (
            id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, author_id BIGINT UNSIGNED NOT NULL,
            name VARCHAR(100) NOT NULL, platform VARCHAR(10) NOT NULL, version INT UNSIGNED NOT NULL,
            rules MEDIUMTEXT NOT NULL, updated TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            UNIQUE KEY author_list (author_id,platform,name), INDEX browse (platform,id),
            FOREIGN KEY (author_id) REFERENCES miga_users(id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        sql($db, "INSERT IGNORE INTO miga_settings (id,version,registration) VALUES(1,1,'moderated')");
    }
    if ($version < 2) {
        sql($db, "CREATE TABLE IF NOT EXISTS miga_invites (
            digest CHAR(64) PRIMARY KEY, expires DATETIME NOT NULL, used TINYINT NOT NULL DEFAULT 0
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        sql($db, 'UPDATE miga_settings SET version=2 WHERE id=1 AND version=1');
    }
    if ($version < 3) {
        sql($db, "CREATE TABLE IF NOT EXISTS miga_import_key (
            id TINYINT PRIMARY KEY, secret BINARY(32) NOT NULL
        ) ENGINE=InnoDB");
        sql($db, 'INSERT INTO miga_import_key(id,secret) VALUES(1,?) ON DUPLICATE KEY UPDATE id=1', [random_bytes(32)]);
        sql($db, "CREATE TABLE IF NOT EXISTS miga_imports (
            list_id BIGINT UNSIGNED NOT NULL, digest BINARY(32) NOT NULL,
            PRIMARY KEY(list_id,digest), FOREIGN KEY (list_id) REFERENCES miga_lists(id) ON DELETE CASCADE
        ) ENGINE=InnoDB");
        sql($db, 'UPDATE miga_settings SET version=3 WHERE id=1 AND version=2');
    }
    if ($version < 4) {
        if (!FTP_LAYOUT) provisionSecurityKey();
        sql($db, "CREATE TABLE IF NOT EXISTS miga_security (
            user_id BIGINT UNSIGNED PRIMARY KEY, epoch CHAR(32) NOT NULL,
            seed CHAR(32) NULL, last_step BIGINT NOT NULL DEFAULT -1, recovery TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES miga_users(id) ON DELETE CASCADE
        ) ENGINE=InnoDB");
        sql($db, "CREATE TABLE IF NOT EXISTS miga_limits (
            bucket BINARY(32) PRIMARY KEY, hits INT UNSIGNED NOT NULL, expires BIGINT NOT NULL,
            INDEX expiry(expires)
        ) ENGINE=InnoDB");
        sql($db, "CREATE TABLE IF NOT EXISTS miga_audit (
            id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, created DATETIME NOT NULL,
            event VARCHAR(40) NOT NULL, actor BIGINT UNSIGNED NULL, target_id BIGINT UNSIGNED NULL,
            origin CHAR(16) NOT NULL, INDEX history(created)
        ) ENGINE=InnoDB");
        sql($db, 'UPDATE miga_settings SET version=4 WHERE id=1 AND version=3');
    }
    if ($version < 5) {
        sql($db, "CREATE TABLE IF NOT EXISTS miga_captcha (
            id TINYINT PRIMARY KEY, registration TINYINT NOT NULL DEFAULT 1, login TINYINT NOT NULL DEFAULT 1
        ) ENGINE=InnoDB");
        sql($db, 'INSERT IGNORE INTO miga_captcha(id) VALUES(1)');
        sql($db, 'UPDATE miga_settings SET version=5 WHERE id=1 AND version=4');
    }
    if ($version < 6) {
        sql($db, "CREATE TABLE IF NOT EXISTS miga_contacts (
            user_id BIGINT UNSIGNED PRIMARY KEY, email VARCHAR(254) UNIQUE, pending VARCHAR(254),
            confirm_hash BINARY(32) UNIQUE, confirm_until BIGINT, reset_hash BINARY(32) UNIQUE, reset_until BIGINT,
            FOREIGN KEY (user_id) REFERENCES miga_users(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_general_ci");
        sql($db, "CREATE TABLE IF NOT EXISTS miga_smtp (id TINYINT PRIMARY KEY, settings TEXT NOT NULL)
            ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        sql($db, "INSERT IGNORE INTO miga_smtp (id,settings) VALUES(1,'{}')");
        sql($db, 'UPDATE miga_settings SET version=6 WHERE id=1 AND version=5');
    }
    $current = schema($db);
    if ($current < SCHEMA) migratePortal($db,$current,SCHEMA,require __DIR__.'/migrations.php');
}

function migratePortal(PDO $db, int $from, int $to, array $steps): void {
    ensure(schema($db) === $from && $to > $from,'Проверьте версию базы данных.');
    $undo = [];
    try {
        for ($i = $from + 1; $i <= $to; $i++) {
            ensure(isset($steps[$i]),'В выпуске отсутствует шаг миграции.');
            $undo[] = $steps[$i]($db);
        }
        ensure(sql($db,'UPDATE miga_settings SET version=? WHERE id=1 AND version=?',[$to,$from])->rowCount() === 1);
    } catch (Throwable $error) {
        try {
            foreach (array_reverse($undo) as $rollback) $rollback();
        } catch (Throwable) {
            throw new InvalidArgumentException('Откат базы не завершён. Проверьте резервную копию.');
        }
        throw $error;
    }
}

function importKey(PDO $db, int $id): string {
    $secret = sql($db, 'SELECT secret FROM miga_import_key WHERE id=1')->fetchColumn();
    if (!is_string($secret) || strlen($secret) !== 32) throw new RuntimeException();
    return hash_hmac('sha256', "list/$id", $secret);
}

function confirmImport(PDO $db, array $request): void {
    $id = filter_var($request['id'] ?? '', FILTER_VALIDATE_INT);
    $key = $request['key'] ?? '';
    $device = $request['device'] ?? '';
    ensure($id > 0 && is_string($key) && is_string($device) && preg_match('/^[a-f0-9]{64}$/D', $device));
    ensure(hash_equals(importKey($db, $id), $key));
    ensure((bool)sql($db, "SELECT l.id FROM miga_lists l JOIN miga_users u ON l.author_id=u.id
        WHERE l.id=? AND u.state='active'", [$id])->fetchColumn());
    $digest = hash('sha256', $key . $device, true);
    if (sql($db, 'SELECT 1 FROM miga_imports WHERE list_id=? AND digest=?', [$id, $digest])->fetchColumn()) return;
    throttle($db, 'imports', origin(), 120, 3600);
    throttle($db, 'list-import', origin() . '/' . $id, 10, 3600);
    try {
        sql($db, 'INSERT INTO miga_imports(list_id,digest) VALUES(?,?)', [$id, $digest]);
    } catch (PDOException $e) {
        if (($e->errorInfo[1] ?? null) !== 1062) throw $e;
    }
}

function install(array $config, array $migration, string $admin, string $password, string $mode): void {
    ensure(isset(MODES[$mode]));
    checkAccount($admin, $password);
    $lock = fopen(__FILE__, 'rb');
    ensure($lock && flock($lock,LOCK_EX | LOCK_NB), 'Установка уже выполняется.');
    $temp = dirname(CONFIG) . '/miga-' . bin2hex(random_bytes(16)) . '.php';
    try {
        clearstatcache(true, CONFIG);
        ensure(!file_exists(CONFIG),'Сайт уже установлен.');
        $db = connectDb($migration);
        checkFreeTables($db);
        if (FTP_LAYOUT) $config['site_key'] = bin2hex(random_bytes(32));
        $content = "<?php\r\nif (!defined('SCHEMA')) { http_response_code(404); exit; }\r\nreturn " . var_export($config, true) . ";\r\n";
        $old = umask(0077);
        try {
            $stream = fopen($temp, 'xb');
            ensure($stream !== false,'Нет доступа к записи конфигурации.');
            try { ensure(fwrite($stream, $content) === strlen($content)); }
            finally { fclose($stream); }
        } finally { umask($old); }
        migrate($db, 0);
        $db = connectDb($config);
        ensure(schema($db) === SCHEMA);
        $db->beginTransaction();
        sql($db, 'UPDATE miga_settings SET registration=? WHERE id=1', [$mode]);
        sql($db, "INSERT INTO miga_users(name,password_hash,state,admin) VALUES(?,?,'active',1)",
            [$admin, password_hash($password, PASSWORD_DEFAULT)]);
        $db->commit();
        ensure(!file_exists(CONFIG) && rename($temp, CONFIG), 'Не удалось сохранить настройки');
    } finally {
        if (is_file($temp)) unlink($temp);
        fclose($lock);
    }
}

function checkAccount(string $name, string $password): void {
    ensure(preg_match('/^[\pL\pN_.-]{3,64}$/uD', $name) === 1, 'Имя должно содержать от 3 до 64 букв, цифр или знаков _ . -');
    ensure(strlen($password) >= 12 && strlen($password) <= 72, 'Длина пароля от 12 до 72 байт');
}

function registerUser(PDO $db, string $name, string $password, string $invitation, string $email = ''): string {
    checkAccount($name, $password);
    $db->beginTransaction();
    try {
        $mode = sql($db, 'SELECT registration FROM miga_settings WHERE id=1 FOR UPDATE')->fetchColumn();
        ensure(isset(MODES[$mode]));
        if ($mode === 'invite') {
            $used = sql($db, 'UPDATE miga_invites SET used=1 WHERE digest=? AND used=0 AND expires>UTC_TIMESTAMP()',
                [hash('sha256', $invitation)]);
            ensure($used->rowCount() === 1, 'Приглашение недействительно или истекло');
        }
        $state = $mode === 'moderated' ? 'pending' : 'active';
        sql($db, 'INSERT INTO miga_users(name,password_hash,state) VALUES(?,?,?)',
            [$name, password_hash($password, PASSWORD_DEFAULT), $state]);
        $id = (int)$db->lastInsertId();
        if ($email !== '') sql($db, 'INSERT INTO miga_contacts(user_id,pending) VALUES(?,?)', [$id,$email]);
        recordEvent($db, 'register', $id);
        $db->commit();
        return $state;
    } catch (Throwable $e) {
        if ($db->inTransaction()) $db->rollBack();
        throw $e;
    }
}

function validIp(string $value): bool {
    $parts = explode('-', $value);
    if (count($parts) > 2) return false;
    if (str_contains($value, '/')) {
        if (!preg_match('~^([^/]+)/([0-9]|[12][0-9]|3[0-2])$~D', $value, $m)) return false;
        $parts = [$m[1]];
    }
    foreach ($parts as $ip) if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) return false;
    return count($parts) === 1 || strcmp(inet_pton($parts[0]), inet_pton($parts[1])) <= 0;
}

function androidPublicIp(string $value): bool {
    $parts = explode('/', $value);
    $range = explode('-', $parts[0]);
    $first = ip2long($range[0]);
    $last = ip2long($range[1] ?? $range[0]);
    if (isset($parts[1])) {
        $mask = 0xffffffff >> (int)$parts[1];
        $first &= ~$mask;
        $last |= $mask;
    }
    foreach (['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16',
              '172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.168.0.0/16','198.18.0.0/15',
              '198.51.100.0/24','203.0.113.0/24','224.0.0.0/3'] as $excluded) {
        [$base,$prefix] = explode('/', $excluded);
        $start = ip2long($base);
        if ($last >= $start && $first <= ($start | (0xffffffff >> (int)$prefix))) return false;
    }
    return true;
}

function applicationLines(array $rules): array {
    $children = array_fill_keys($rules['childApps'] ?? [], true);
    return array_map(static fn(string $app): string => $app.(isset($children[$app]) ? ' /children' : ''), $rules['apps'] ?? []);
}

function rules(string $platform, array $input): array {
    ensure(isset(PLATFORMS[$platform]));
    if ($platform === 'universal') {
        $input['apps'] ??= '';
        ensure(is_string($input['apps']) && trim($input['apps']) === '', 'Универсальный список поддерживает только домены и IPv4. Для приложений выберите Windows или Android');
    }
    $result = [];
    $total = 0;
    $children = [];
    $seenApps = [];
    foreach (['apps','domains','ips'] as $kind) {
        ensure(is_string($input[$kind] ?? null) && strlen($input[$kind]) <= 300000);
        $values = [];
        foreach (preg_split('/\R/u', $input[$kind]) ?: [] as $line) {
            $value = trim($line);
            if ($value === '') continue;
            if ($kind === 'apps' && $platform === 'windows') {
                $inherit = str_ends_with($value, ' /children');
                if ($inherit) $value = rtrim(substr($value, 0, -10));
            }
            ensure(++$total <= 1000, 'До 1000 правил');
            if ($kind !== 'apps' || $platform !== 'windows')
                ensure(strlen($value) <= 255, 'До 255 байт на правило');
            if ($kind === 'domains') {
                $value = strtolower(rtrim($value, '.'));
                $base = str_starts_with($value, '*.') ? substr($value, 2) : $value;
                ensure(str_contains($base, '.') && !preg_match('/\.\d+$/D', $base) &&
                    filter_var($base, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME), 'Проверьте домены. Используйте ASCII или Punycode');
            } elseif ($kind === 'ips') {
                ensure(validIp($value), 'Проверьте адреса IPv4, диапазоны и CIDR');
                if ($platform === 'android' || $platform === 'universal')
                    ensure(androidPublicIp($value), "Правило $value пересекается с сетью, исключённой на Android");
            } elseif ($platform === 'windows') {
                $length = preg_match_all('/./us', $value);
                $dot = strrpos($value, '.');
                ensure($dot !== false && $dot > 0 && !str_ends_with($value, '.') &&
                    preg_match('~^[^<>:"/\\\\|?*\p{Cc}]+$~uD', $value) === 1 &&
                    $length + preg_match_all('/[\x{10000}-\x{10FFFF}]/u', $value) <= 255,
                    'Укажите имя файла процесса Windows с расширением, до 255 символов');
                $matches = preg_grep('~\A'.preg_quote($value, '~').'\z~iu', $seenApps[$length] ?? []);
                ensure($matches !== false);
                if ($matches) {
                    ensure(isset($children[reset($matches)]) === $inherit, 'Укажите один вариант наследования для приложения');
                    continue;
                }
                $seenApps[$length][] = $value;
                if ($inherit) $children[$value] = true;
            } else {
                ensure((bool)preg_match('/^[a-zA-Z0-9_]+(\.[a-zA-Z0-9_]+)+$/D', $value), 'Укажите пакеты Android');
            }
            $values[$value] = true;
        }
        $result[$kind] = array_keys($values);
    }
    if ($children) $result['childApps'] = array_keys($children);
    ensure($total > 0, 'Добавьте хотя бы одно правило');
    return $result;
}

function publish(PDO $db, int $user, string $name, string $platform, array $input, int $id, int $version): void {
    ensure((bool)preg_match('/^[^\pC]{1,100}$/uD', $name), 'Укажите название до 100 символов');
    $payload = json_encode(rules($platform, $input), JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
    if ($id === 0) {
        sql($db, 'INSERT INTO miga_lists(author_id,name,platform,version,rules) VALUES(?,?,?,1,?)',
            [$user,$name,$platform,$payload]);
    } else {
        $changed = sql($db, 'UPDATE miga_lists SET name=?,rules=?,version=version+1 WHERE id=? AND author_id=? AND platform=? AND version=?',
            [$name,$payload,$id,$user,$platform,$version]);
        ensure($changed->rowCount() === 1, 'Публикация изменилась или недоступна');
    }
}

function catalog(PDO $db, string $platform, string $query, int $id, int $page, bool $includeUniversal = false, bool $summary = false): array {
    ensure(($platform === '' || isset(PLATFORMS[$platform])) && $page > 0 && $page <= 100000 && $id >= 0 && strlen($query) <= 400);
    $counts = $summary && !$id ? ",COUNT(*) OVER() AS total,
        JSON_LENGTH(l.rules,'$.apps') + JSON_LENGTH(l.rules,'$.domains') + JSON_LENGTH(l.rules,'$.ips') AS rule_count" : '';
    if ($summary) $counts .= ',(SELECT COUNT(*) FROM miga_imports i WHERE i.list_id=l.id) AS downloads';
    $select = 'SELECT l.id,l.name,l.platform,l.version,u.name AS author' . ($id ? ',l.rules' : '') . $counts .
        " FROM miga_lists l JOIN miga_users u ON u.id=l.author_id WHERE u.state='active'";
    $args = [];
    if ($platform !== '') {
        $select .= $includeUniversal && isset(CLIENTS[$platform]) ? " AND l.platform IN (?, 'universal')" : ' AND l.platform=?';
        $args[] = $platform;
    }
    if ($id) { $select .= ' AND l.id=?'; $args[] = $id; }
    elseif ($query !== '') {
        $select .= ' AND (LOCATE(?,l.name)>0 OR LOCATE(?,u.name)>0)';
        $args[] = $query;
        $args[] = $query;
    }
    $offset = $id ? 0 : ($page - 1) * 20;
    $rows = sql($db, $select . " ORDER BY l.id DESC LIMIT 20 OFFSET $offset", $args)->fetchAll();
    foreach ($rows as &$row) {
        $row['id'] = (int)$row['id'];
        $row['version'] = (int)$row['version'];
        if ($id) {
            $row += json_decode($row['rules'], true, 8, JSON_THROW_ON_ERROR);
            unset($row['rules']);
        }
    }
    return $rows;
}
