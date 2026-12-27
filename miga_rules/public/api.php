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

header('Content-Type: application/json; charset=utf-8');
ini_set('display_errors', '0');
securityHeaders();
header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
try {
    $method = $_SERVER['REQUEST_METHOD'];
    ensure(in_array($method, ['GET','POST'], true));
    if (!is_file(CONFIG)) throw new RuntimeException();
    $db = connectDb(require CONFIG);
    if (schema($db) !== SCHEMA) throw new RuntimeException();
    if ($method === 'POST') {
        throttle($db, 'confirm-ip', origin(), 120, 60);
        ensure(($_POST['action'] ?? '') === 'import');
        confirmImport($db, $_POST);
        http_response_code(204);
        exit;
    }
    if (($_GET['action'] ?? '') === 'update') {
        $settings = sql($db, 'SELECT * FROM miga_settings WHERE id=1')->fetch();
        header('Cache-Control: no-store');
        echo json_encode(['update'=>publishedUpdate($settings,$_GET['platform'] ?? '',$_GET['format'] ?? '')],JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
        exit;
    }
    $rows = catalog($db, $_GET['platform'] ?? '', trim($_GET['q'] ?? ''), (int)($_GET['id'] ?? 0), (int)($_GET['page'] ?? 1),
        ($_GET['include_universal'] ?? '') === '1');
    if (isset($rows[0]['apps']) && ($_GET['import_key'] ?? '') === '1') {
        throttle($db, 'preview-key', origin(), 120, 60);
        $rows[0]['importKey'] = importKey($db, $rows[0]['id']);
    }
    echo json_encode(['lists' => $rows], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
} catch (Throttled $e) {
    header('Retry-After: ' . $e->retry);
    http_response_code(429);
    echo '{"error":"rate_limited"}';
} catch (Throwable $e) {
    http_response_code($e instanceof InvalidArgumentException || $e instanceof TypeError ? 400 : 503);
    echo '{"error":"catalog_unavailable"}';
}
