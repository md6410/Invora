<?php
/* دفتر فاکتور — نمایش یا دانلود فایل‌های کاتالوگ و گالری برای کاربرِ واردشده (با Range برای فیلم) */
declare(strict_types=1);
define('DF', 1);
require __DIR__ . '/inc/lib.php';

df_headers('api');
/* the in-app viewer shows PDFs in an iframe of the same site: allow that (only same-origin), nothing else */
if (!isset($_GET['dl']) && !isset($_GET['thumb'])) { header('X-Frame-Options: SAMEORIGIN'); header("Content-Security-Policy: frame-ancestors 'self'"); }
df_session_start();
if (!df_logged_in()) { http_response_code(401); header('Content-Type: text/plain; charset=utf-8'); exit('ابتدا وارد برنامه شوید.'); }
$dek = df_dek();
session_write_close();
/* فایلی که مشتری با «لینک بارگذاری» فرستاده (پرونده‌ی مشتری) */
if (isset($_GET['up'])) {
    if (!df_perm_any(['acc', 'customers'])) { http_response_code(403); exit; }
    $id = (string)$_GET['up'];
    $db = upl_db(); $f = upl_valid_id($id) ? ($db['files'][$id] ?? null) : null;
    $l = $f ? ($db['links'][(string)$f['l']] ?? null) : null;
    $k = $l ? upl_link_key($l, (string)$dek) : null;
    if (!$f || empty($f['done']) || $k === null) { http_response_code(404); exit; }
    $m = upl_file_meta($f, $k);
    gal_stream_chunks(upl_dir($id), 'up:' . $id . ':', (int)$f['size'], UPL_CHUNK, $k, (string)($m['type'] ?? ''), (string)($m['name'] ?? 'file'), isset($_GET['dl']));
}
$id = (string)($_GET['id'] ?? '');
if (!gal_valid_id($id)) { http_response_code(404); exit; }
$it = gal_items()[$id] ?? null;
$k = $it ? gal_key($it, (string)$dek) : null;
if (!$it || $k === null) { http_response_code(404); exit; }
$m = gal_meta($it, (string)$dek);
gal_stream($id, $k, (string)($m['type'] ?? ''), (string)($m['name'] ?? 'file'), isset($_GET['dl']), isset($_GET['thumb']));
